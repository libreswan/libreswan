/* Process IKEv2 IKE_SA_INIT packets, for libreswan
 *
 * Copyright (C) 1997 Angelos D. Keromytis.
 * Copyright (C) 1998-2010,2013-2017 D. Hugh Redelmeier <hugh@mimosa.com>
 * Copyright (C) 2007-2008 Michael Richardson <mcr@xelerance.com>
 * Copyright (C) 2009 David McCullough <david_mccullough@securecomputing.com>
 * Copyright (C) 2008-2011 Paul Wouters <paul@xelerance.com>
 * Copyright (C) 2010 Simon Deziel <simon@xelerance.com>
 * Copyright (C) 2010 Tuomo Soini <tis@foobar.fi>
 * Copyright (C) 2011-2012 Avesh Agarwal <avagarwa@redhat.com>
 * Copyright (C) 2012 Paul Wouters <paul@libreswan.org>
 * Copyright (C) 2012-2019 Paul Wouters <pwouters@redhat.com>
 * Copyright (C) 2013 Matt Rogers <mrogers@redhat.com>
 * Copyright (C) 2015-2019 Andrew Cagney
 * Copyright (C) 2016-2018 Antony Antony <appu@phenome.org>
 * Copyright (C) 2017 Sahana Prasad <sahana.prasad07@gmail.com>
 * Copyright (C) 2020 Yulia Kuzovkova <ukuzovkova@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <https://www.gnu.org/licenses/gpl2.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

#include "defs.h"

#include "ikev2_ike_sa_init.h"

#include "ike_alg_hash.h"
#include "demux.h"
#include "log.h"
#include "state.h"
#include "crypt_dh.h"
#include "ke_helper.h"
#include "ike_alg.h"
#include "ike_alg_integ.h"
#include "connections.h"
#include "ikev2_states.h"
#include "instantiate.h"
#include "pending.h"
#include "ikev2_parent.h"
#include "ikev2_ipseckey.h"
#include "ikev2_proposals.h"
#include "ikev2_redirect.h"
#include "ikev2_vendorid.h"
#include "ikev2_certreq.h"
#include "pluto_stats.h"
#include "ikev2_nat.h"
#include "nat_traversal.h"
#include "ikev2_ike_intermediate.h"
#include "ikev2_ike_auth.h"
#include "ikev2_cookie.h"
#include "ikev2_eap.h"
#include "unpack.h"
#include "ikev2_message.h"
#include "ikev2_send.h"
#include "ikev2_packet.h"
#include "passert.h"
#include "state.h"
#include "ikev2.h"		/* for ikev2_state_transition_fn */
#include "ikev2_prf.h"
#include "crypt_symkey.h"
#include "ikev2_notification.h"
#include "ipsecconf/setup.h"
#include "ikev2_ke.h"
#include "ikev2_supported_auth.h"
#include "server.h"		/* for connect_to_tcp_endpoint() */
#include "iface.h"
#include "ip_protocol.h"
#include "ip_endpoint.h"

static ke_and_nonce_cb initiate_v2_IKE_SA_INIT_request_continue;	/* type assertion */
static dh_shared_secret_cb process_v2_IKE_SA_INIT_response_continue;	/* type assertion */
static ke_and_nonce_cb process_v2_IKE_SA_INIT_request_continue;		/* forward decl and type assertion */
static ikev2_state_transition_fn process_v2_IKE_SA_INIT_request;
static ikev2_state_transition_fn process_v2_IKE_SA_INIT_response;
static ikev2_state_transition_fn process_v2_IKE_SA_INIT_response_v2N_INVALID_KE_PAYLOAD;

static ikev2_llog_success_fn llog_success_process_v2_IKE_SA_INIT_request;
static ikev2_llog_success_fn llog_success_process_v2_IKE_SA_INIT_response;

void llog_success_process_v2_IKE_SA_INIT_request(struct ike_sa *ike,
						 const struct msg_digest *md)
{
	PEXPECT(ike->sa.logger, v2_msg_role(md) == MESSAGE_REQUEST);
	LLOG_JAMBUF(RC_LOG, ike->sa.logger, buf) {
		jam_string(buf, "sent IKE_SA_INIT response to ");
		jam_endpoint_address_protocol_port_sensitive(buf, &ike->sa.st_remote_endpoint);
		jam_string(buf, " ");
		jam_v2_ike_protection(buf, ike);
		jam_string(buf, ", expecting ");
		jam_v2_exchanges(buf, &ike->sa.st_state->v2.ike_responder_exchanges);
	}
}

void llog_success_process_v2_IKE_SA_INIT_response(struct ike_sa *ike,
						  const struct msg_digest *md)
{
	PEXPECT(ike->sa.logger, v2_msg_role(md) == MESSAGE_RESPONSE);
	LLOG_JAMBUF(RC_LOG, ike->sa.logger, buf) {

		jam_string(buf, "processed IKE_SA_INIT response from ");
		jam_endpoint_address_protocol_port_sensitive(buf, &md->sender);
		jam_string(buf, " ");

		jam_v2_ike_protection(buf, ike);

		jam_string(buf, ", initiating ");
		enum ikev2_exchange ix =
			(next_is_ikev2_ike_intermediate_exchange(ike) ? ISAKMP_v2_IKE_INTERMEDIATE :
			 ISAKMP_v2_IKE_AUTH);
		jam_enum_short(buf, &ikev2_exchange_names, ix);
	}
}

static bool save_v2N_SIGNATURE_HASH_ALGORITHMS(struct ike_sa *ike,
					       const struct msg_digest *md)
{
	if (md->v2N_status[v2N_status_SIGNATURE_HASH_ALGORITHMS] == NULL) {
		/* nothing to save */
		return true;
	}

	if (ikev2_signature_hash_algorithms == YNA_NO) {
		llog(RC_LOG, ike->sa.logger, "ignoring SIGNATURE_HASH_ALGORITHMS notification");
		return true;
	}

	struct pbs_in pbs = md->v2N_status[v2N_status_SIGNATURE_HASH_ALGORITHMS]->pbs;
	ike->sa.st_seen_hashnotify = true;
	while (pbs_left(&pbs) > 0) {

		uint16_t nh_value = 0;
		passert(sizeof(nh_value) == RFC_7427_HASH_ALGORITHM_IDENTIFIER_SIZE);
		diag_t d = pbs_in_thing(&pbs, nh_value,
					"hash algorithm identifier (network ordered)");
		if (d != NULL) {
			llog(RC_LOG, ike->sa.logger, "%s", str_diag(d));
			pfree_diag(&d);
			return false;
		}

		enum ikev2_hash_algorithm h_value = ntohs(nh_value);
		name_buf b;
		const struct hash_desc *hash = ikev2_hash_desc(h_value, &b);
		if (hash == NULL) {
			llog(RC_LOG, ike->sa.logger, "received and ignored unknown hash algorithm %s", b.buf);
			continue;
		}

		struct authby peer_pubkey_mask =
			authby_and_hash(authby_v2AUTH_digsig_payload(), hash);
		if (!authby_is_set(peer_pubkey_mask)) {
			ldbg(ike->sa.logger, "digsig: received and ignored unacceptable pubkey hash algorithm %s", hash->common.fqn);
			continue;
		}

		authby_buf ab;
		ldbg(ike->sa.logger, "digsig: received and accepted hash algorithm %s; adding %s",
		     hash->common.fqn, str_authby(peer_pubkey_mask, &ab));
		ike->sa.st_v2_digsig.peer_pubkey_mask =
			authby_or(ike->sa.st_v2_digsig.peer_pubkey_mask,
				  peer_pubkey_mask);
	}
	return true;
}

bool calc_v2_new_ike_keymat(struct ike_sa *ike,
			    const ike_spis_t *new_ike_spis,
			    where_t where)
{
	struct logger *logger = ike->sa.logger;
	PK11SymKey *shared = ike->sa.st_dh_shared_secret;
	const struct prf_desc *prf = ike->sa.st_oakley.ta_prf;

	ldbg(logger, "%s() calculating skeyseed using prf=%s",
	     __func__, prf->common.fqn);

	/* generate SKEYSEED from key=(Ni|Nr), hash of shared */
	PK11SymKey *skeyseed = ikev2_IKE_SA_INIT_skeyseed(prf, ike->sa.st_ni, ike->sa.st_nr,
							  shared, logger);
	if (skeyseed == NULL) {
		llog_pexpect(logger, where, "rekey SKEYSEED failed");
		return false;
	}

	calc_v2_ike_keymat(&ike->sa, skeyseed, new_ike_spis);
	symkey_delref(logger, "skeyseed", &skeyseed);
	return true;
}

/*
 *
 ***************************************************************
 *****                   PARENT_OUTI1                      *****
 ***************************************************************
 *
 *
 * Initiate an Oakley Main Mode exchange.
 *       HDR, SAi1, KEi, Ni   -->
 *
 * Note: this is not called from demux.c, but from initiate().
 *
 */

struct ike_sa *initiate_v2_IKE_SA_INIT_request(struct connection *c,
					       struct state *predecessor,
					       const struct child_policy *policy,
					       const threadtime_t *inception,
					       shunk_t sec_label,
					       bool detach_whack)
{
	struct ike_sa *ike = new_v2_ike_sa_initiator(c);
	if (ike == NULL) {
		return NULL;
	}

	struct verbose verbose = VERBOSE(DEBUG_STREAM, ike->sa.logger, NULL);

	start_v2_exchange(ike, &v2_IKE_SA_INIT_exchange, HERE);
	statetime_t start = statetime_backdate(&ike->sa, inception);

	/* set up new state */
	passert(ike->sa.st_ike_version == IKEv2);
	passert(ike->sa.st_state == &state_v2_IKE_SA_INIT_I0);
	passert(ike->sa.st_sa_role == SA_INITIATOR);

	if (is_labeled(c) && sec_label.len == 0) {
		/*
		 * Establishing a sec_label connection yet there's no
		 * sec-label for the child.
		 *
		 * Assume this is a forced UP aka childless IKE SA.
		 */
		PEXPECT(ike->sa.logger, is_labeled_parent(c));
		ldbg(ike->sa.logger,
		     "labeled parent connection with sec_label="PRI_SHUNK" but no child sec_label; assuming childless",
		     pri_shunk(c->config->sec_label));
	} else if (!has_child_policy(policy)) {
		/*
		 * When replacing (re-authenticating) the IKE (ISAKMP)
		 * SA, policy=LEMPTY stopping the code adding a
		 * pending child - the Child will be lurking on the
		 * replace queue!?!
		 */
		ldbg(ike->sa.logger,
		     "omitting CHILD SA payloads from the IKE_AUTH request as no child policy");
	} else if (impair.omit_v2_ike_auth_child) {
		llog(IMPAIR_STREAM, ike->sa.logger, "omitting CHILD SA payloads from the IKE_AUTH request");
	} else if (is_labeled(c)) {
		/*
		 * Need to release the reference returned by
		 * instantiate() (append_pending() will take its own
		 * reference).
		 */
		PEXPECT(ike->sa.logger, sec_label.len > 0);
		PEXPECT(ike->sa.logger, is_labeled_parent(c));
		PEXPECT(ike->sa.logger, c == ike->sa.st_connection);
		struct connection *cc = labeled_parent_instantiate(ike, sec_label, HERE);
		append_pending(ike, cc, policy,
			       (predecessor == NULL ? SOS_NOBODY : predecessor->st_serialno),
			       sec_label, true/*part of initiate*/, detach_whack);
		connection_delref(&cc, ike->sa.logger);
	} else {
		PEXPECT(ike->sa.logger, sec_label.len == 0);
		append_pending(ike, c, policy,
			       (predecessor == NULL ? SOS_NOBODY : predecessor->st_serialno),
			       sec_label, true/*part of initiate*/, detach_whack);
	}

	/*
	 * XXX: this is the first of two IKE_SA_INIT messages that are
	 * logged when building and sending an IKE_SA_INIT request:
	 *
	 * 1. initiating IKEv2 connection
	 *
	 *    The state has been started and the first task has been
	 *    off-loaded.  Since the connection is oriented, it is
	 *    assumed that the peer's address has been resolved.
	 *
	 *    XXX: can the dns lookup be resolved here as part of the
	 *    off load?
	 *
	 * 2. sending IKE_SA_INIT request ...
	 *
	 *    The message has been constructed and sent
	 */

	LLOG_JAMBUF(RC_LOG, ike->sa.logger, buf) {
		jam_string(buf, "initiating IKEv2 connection");
		if (predecessor != NULL) {
			jam_string(buf, " (replacing ");
			if (IS_CHILD_SA_ESTABLISHED(predecessor)) {
				jam_string(buf, "established Child SA");
			} else if (IS_IKE_SA_ESTABLISHED(predecessor)) {
				jam_string(buf, "established IKE SA");
			} else if (IS_IKE_SA(predecessor)) {
				jam_string(buf, "establishing IKE SA");
			} else {
				jam_string(buf, "establishing Child SA");
			}
			jam_string(buf, " ");
			jam_so(buf, predecessor->st_serialno);
			jam_string(buf, ")");
		}
		jam_string(buf, " to ");
#if 0
		jam_endpoint_address_protocol_port_sensitive(buf, &ike->sa.st_remote_endpoint);
#else
		ip_address remote_address = endpoint_address(ike->sa.st_remote_endpoint);
		jam_address_sensitive(buf, &remote_address);
#endif
		if (c->remote->config->host.host.type == KH_IPHOSTNAME) {
			jam_string(buf, " (");
			jam_string(buf, c->remote->config->host.host.value);
			jam_string(buf, ")");
		}
#if 0
#else
		const struct ip_protocol *protocol = endpoint_protocol(ike->sa.st_remote_endpoint);
		jam_string(buf, " using ");
		jam_string(buf, protocol->name);
#endif
	}

	if (predecessor != NULL) {
		if (IS_IKE_SA_ESTABLISHED(predecessor)) {
			ike->sa.st_v2_ike_pred = predecessor->st_serialno;
		}
		move_pending(ike_sa(predecessor, HERE), ike);
	}

	/*
	 * XXX: hack: detach from whack _after_ the above message has
	 * been logged.  Better to do that in the caller?
	 */
	if (detach_whack) {
		release_whack(ike->sa.logger, HERE);
	}

	if (ENABLE_IPSECKEY && id_ipseckey_allowed(ike, IKEv2_AUTH_RESERVED)) {
		/*
		 * XXX: prefetch the IPSECKEY in the background.  The
		 * result is stored, as a pubkey, in PLUTO_PUBKEYS.
		 *
		 * The IKE_AUTH code will then attempt to search
		 * PLUTO_PUBKEYS for the requested key.
		 *
		 * Since the operation is not synchronised.  There's
		 * no guarentee that the key is available during
		 * IKE_AUTH; and no way to detect a failed key fetch.
		 */
		if (!initiator_fetch_idr_ipseckey(ike)) {
			llog_sa(RC_LOG, ike,
				"fetching IDr IPsec key using DNS failed");
			delete_ike_sa(&ike);
			return NULL;
		}
	}

	/*
	 * Initialize ike->sa.st_oakley, including the group number.
	 * Grab the DH group from the first configured proposal and build KE.
	 */
	const struct ikev2_proposals *ike_proposals = c->config->v2_ike_proposals;
	ike->sa.st_oakley.ta_dh = ikev2_proposals_first_kem(ike_proposals, verbose);
	if (ike->sa.st_oakley.ta_dh == NULL) {
		llog_sa(RC_LOG, ike, "proposals do not contain a valid DH");
		delete_ike_sa(&ike);
		return NULL;
	}

	/*
	 * Calculate KE and Nonce.
	 */
	submit_ke_and_nonce(/*callback*/&ike->sa, /*task*/&ike->sa, /*no-md*/NULL,
			    ike->sa.st_oakley.ta_dh,
			    initiate_v2_IKE_SA_INIT_request_continue,
			    detach_whack, HERE);
	statetime_stop(&start, "%s()", __func__);
	return ike;
}

stf_status initiate_v2_IKE_SA_INIT_request_continue(struct state *ike_st,
						    struct msg_digest *null_md,
						    struct dh_local_secret *local_secret,
						    chunk_t *nonce)
{
	struct ike_sa *ike = pexpect_ike_sa(ike_st);
	pexpect(ike->sa.st_sa_role == SA_INITIATOR);
	pexpect(null_md == NULL);
	/* I1 is from INVALID KE */
	pexpect(ike->sa.st_state == &state_v2_IKE_SA_INIT_I0 ||
		ike->sa.st_state == &state_v2_IKE_SA_INIT_I);
	ldbg(ike->sa.logger, "%s() for "PRI_SO" %s",
	     __func__, pri_so(ike->sa.st_serialno), ike->sa.st_state->name);

	if (local_secret == NULL) {
		return STF_FATAL;
	}

	unpack_KE_from_helper(&ike->sa, local_secret, &ike->sa.st_gi);
	unpack_nonce(&ike->sa.st_ni, nonce);
	return record_v2_IKE_SA_INIT_request(ike) ? STF_OK : STF_INTERNAL_ERROR;
}

static bool emit_hash(struct pbs_out *pbs,
		      const struct authby supported_authby,
		      const struct hash_desc *hash)
{
	if (authby_has_hash(supported_authby, hash)) {
		uint8_t hash_id[RFC_7427_HASH_ALGORITHM_IDENTIFIER_SIZE];
		hton_thing(hash->ikev2_alg_id, hash_id);
		if (!pbs_out_thing(pbs, hash_id,
				   "hash algorithm identifier")) {
			/* already logged */
			return false;
		}
	}
	return true;
}

static bool emit_v2N_SIGNATURE_HASH_ALGORITHMS(struct pbs_out *outs)
{
	const struct authby supported_authby = authby_v2AUTH_digsig_payload();
	v2_notification_t ntype = v2N_SIGNATURE_HASH_ALGORITHMS;

	struct pbs_out n_pbs;
	if (!open_v2N_output_pbs(outs, ntype, &n_pbs)) {
		llog(RC_LOG, outs->logger, "error initializing notify payload for notify message");
		return false;
	}

	for (const struct hash_desc **hashp = next_hash_desc(NULL);
	     hashp != NULL; hashp = next_hash_desc(hashp)) {
		if (!emit_hash(&n_pbs, supported_authby, *hashp)) {
			return false;
		}
	}

	close_pbs_out(&n_pbs);
	return true;
}


static enum yna_options full_transcript_auth_policy(const struct connection *c)
{
	switch (ikev2_ike_sa_init_full_transcript_auth) {
	case YNA_YES:
	case YNA_NO:
		return ikev2_ike_sa_init_full_transcript_auth;
	case YNA_AUTO:
		return c->config->ike_sa_init_full_transcript_auth;
	case YNA_UNSET:
		break;
	}
	bad_case(ikev2_ike_sa_init_full_transcript_auth);
}

bool record_v2_IKE_SA_INIT_request(struct ike_sa *ike)
{
	struct connection *c = ike->sa.st_connection;

	struct v2_message request;
	if (!open_v2_message("IKE_SA_INIT request",
			     ike, ike->sa.logger, NULL/*request*/,
			     ISAKMP_v2_IKE_SA_INIT,
			     reply_buffer, sizeof(reply_buffer),
			     &request, UNENCRYPTED_PAYLOAD)) {
		return false;
	}

	switch (impair.ddos_cookie) {
	case IMPAIR_DDOS_COOKIE_ADD:
		if (ike->sa.st_dcookie.ptr == NULL) {
			llog(IMPAIR_STREAM, ike->sa.logger, "adding unsolicited and mangled DDOS cookie");
			uint8_t byte = 0;
			messupn(&byte, sizeof(byte));
			replace_chunk(&ike->sa.st_dcookie, THING_AS_SHUNK(byte), "mangled dcookie");
		}
		break;
	case IMPAIR_DDOS_COOKIE_MANGLE:
		/* add or mangle a dcookie so what we will send is bogus */
		if (ike->sa.st_dcookie.ptr != NULL) {
			llog(IMPAIR_STREAM, ike->sa.logger, "mangling DDOS cookie sent by peer");
			uint8_t byte = 0;
			messupn(&byte, sizeof(byte));
			replace_chunk(&ike->sa.st_dcookie, THING_AS_SHUNK(byte), "mangled dcookie");
		}
		break;
	}

	/*
	 * https://tools.ietf.org/html/rfc5996#section-2.6
	 * reply with the anti DDOS cookie if we received one (remote is under attack)
	 */
	if (ike->sa.st_dcookie.ptr != NULL) {
		/* In v2, for parent, protoid must be 0 and SPI must be empty */
		if (!emit_v2N_hunk(v2N_COOKIE, ike->sa.st_dcookie, request.pbs)) {
			return false;
		}
	}

	/* SA out */

	const struct ikev2_proposals *ike_proposals = c->config->v2_ike_proposals;
	if (!emit_v2SA_proposals(request.pbs, ike_proposals,
				 null_shunk /* IKE - no CHILD SPI */)) {
		return false;
	}

	/*
	 * ??? from here on, this looks a lot like the end of
	 * ikev2_in_IKE_SA_INIT_I_out_IKE_SA_INIT_R_tail.
	 */

	/* send KE */
	if (!emit_v2KE(HUNK_AS_SHUNK(&ike->sa.st_gi), ike->sa.st_oakley.ta_dh, request.pbs))
		return false;

	/* send NONCE */
	{
		struct pbs_out pb;
		struct ikev2_generic in = {
			.isag_critical = build_ikev2_critical(false, ike->sa.logger),
		};

		if (!pbs_out_struct(request.pbs, in, &ikev2_nonce_desc, &pb) ||
		    !pbs_out_hunk(&pb, ike->sa.st_ni, "IKEv2 nonce"))
			return false;

		close_pbs_out(&pb);
	}

	/* Send fragmentation support notification */
	if (c->config->ike_frag.allow) {
		if (!emit_v2N(v2N_IKEV2_FRAGMENTATION_SUPPORTED, request.pbs))
			return false;
	}

	/* Send USE_PPK Notify payload */
	if (c->config->ppk.allow) {
		if (!emit_v2N(v2N_USE_PPK, request.pbs))
			return false;
	}

	/* Send INTERMEDIATE_EXCHANGE_SUPPORTED (and maybe USE_PPK_INT) Notify payload */
	if (c->config->intermediate) {
		if (!emit_v2N(v2N_INTERMEDIATE_EXCHANGE_SUPPORTED, request.pbs))
			return false;
		if (c->config->ppk.allow) {
			if (!emit_v2N(v2N_USE_PPK_INT, request.pbs))
				return false;
		}
	}

	/* Send IKE_SA_INIT_FULL_TRANSCRIPT_AUTH Notify payload */
	if (full_transcript_auth_policy(c) != YNA_NO) {
		if (!emit_v2N(v2N_IKE_SA_INIT_FULL_TRANSCRIPT_AUTH, request.pbs))
			return false;
	}

	/* Send CHILD_SA_PFS_INFO_SUPPORTED notify (draft-ietf-ipsecme-child-pfs-info) */
	if (config_setup_yn(KYN_CHILD_SA_PFS_INFO_SUPPORTED)) {
		if (!emit_v2N(v2N_CHILD_SA_PFS_INFO_SUPPORTED, request.pbs))
			return false;
	}

	/* Send SEPARATE_TRANSPORTS Notify payload */
	if (c->config->separate_transports != YNA_NO) {
		if (!emit_v2N(v2N_SEPARATE_TRANSPORTS, request.pbs))
			return false;
	}

	/* first check if this IKE_SA_INIT came from redirect
	 * instruction.
	 * - if yes, send the v2N_REDIRECTED_FROM
	 *   with the identity of previous gateway
	 * - if not, check if we support redirect mechanism
	 *   and send v2N_REDIRECT_SUPPORTED if we do
	 */
	if (address_is_specified(c->redirect.ip)) {
		if (!emit_v2N_REDIRECTED_FROM(&c->redirect.old_gw_address, request.pbs)) {
			return false;
		}
	} else if (c->config->redirect.accept) {
		if (!emit_v2N(v2N_REDIRECT_SUPPORTED, request.pbs))
			return false;
	}

	/*
	 * Always? send the initiator's SIGNATURE_HASH_ALGORITHMS
	 * notification.
	 */
	switch (ikev2_signature_hash_algorithms) {
	case YNA_YES:
		ldbg(ike->sa.logger, "send-signature-hash_algorithms? YES");
		if (!emit_v2N_SIGNATURE_HASH_ALGORITHMS(request.pbs)) {
			return false;
		}
		break;
	case YNA_NO:
		ldbg(ike->sa.logger, "send-signature-hash_algorithms? NO");
		break;
	case YNA_AUTO:
		if (authby_has_v2AUTH_digsig_payload(c->local->host.config->authby) ||
		    authby_has_v2AUTH_digsig_payload(c->remote->host.config->authby)) {
			ldbg(ike->sa.logger, "send-signature-hash_algorithms=auto? YES");
			if (!emit_v2N_SIGNATURE_HASH_ALGORITHMS(request.pbs)) {
				return false;
			}
			break;
		}
		ldbg(ike->sa.logger, "send-signature-hash_algorithms=auto? NO");
		break;
	case YNA_UNSET:
		bad_case(ikev2_signature_hash_algorithms);
	}

	/* Send NAT-T Notify payloads */
	if (!ikev2_out_nat_v2n(request.pbs, &ike->sa, &zero_ike_spi/*responder unknown*/))
		return false;

	/* From here on, only payloads left are Vendor IDs */
	if (c->config->host.send_vendorid) {
		if (!emit_v2V(request.pbs, config_setup_vendorid()))
			return false;
	}

	if (c->config->host.send_vid_fake_strongswan) {
		if (!emit_v2VID(request.pbs, VID_STRONGSWAN))
			return false;
	}

	/*
	 * Announce to the world that this end likes NULL
	 * authentication (either accepts NULL authentication or is
	 * going to use to authenticate).
	 *
	 * XXX: is announcing to the world that this end accepts NULL
	 * authentication really a good idea?
	 *
	 * XXX: should this check POLICY_OPPORTUNISTIC?
	 */
	if (authby_has(c->local->host.config->authby, AUTH_NULL) ||
	    authby_has(c->remote->host.config->authby, AUTH_NULL)) {
		if (!emit_v2VID(request.pbs, VID_OPPORTUNISTIC))
			return false;
	}

	if (!close_and_record_v2_message(&request)) {
		return false;
	}

	/* save packet for later signing */
	save_first_outbound_ikev2_packet("IKE_SA_INIT request",
					 ike, &request);

	return true;
}

/*
 *
 ***************************************************************
 *                       PARENT_INI1                       *****
 ***************************************************************
 *  -
 *
 *
 */

/* no state: none I1 --> R1
 *                <-- HDR, SAi1, KEi, Ni
 * HDR, SAr1, KEr, Nr, [CERTREQ] -->
 */

stf_status process_v2_IKE_SA_INIT_request(struct ike_sa *ike,
					  struct child_sa *null_child,
					  struct msg_digest *md)
{
	v2_notification_t n;
	struct verbose verbose = VERBOSE(DEBUG_STREAM, ike->sa.logger, NULL);

	vassert(ike->sa.st_ike_version == IKEv2);
	vassert(ike->sa.st_state == &state_v2_UNSECURED_R);
	vassert(ike->sa.st_sa_role == SA_RESPONDER);
	vassert(null_child == NULL);

	/*
	 * This log line establishes that resources (such as the state
	 * structure) have been allocated and the packet is being
	 * processed for real.
	 */

	struct connection *c = ike->sa.st_connection;
	natify_ikev2_ike_responder_endpoints(ike, md);

	/* Vendor ID processing */
	for (struct payload_digest *v = md->chain[NEXT_PAYLOAD_v2V]; v != NULL; v = v->next) {
		handle_v2_vendorid(pbs_in_left(&v->pbs), ike->sa.logger);
	}

	/* Get the proposals ready. */
	const struct ikev2_proposals *ike_proposals = c->config->v2_ike_proposals;

	/*
	 * Select the proposal.
	 */
	n = process_v2SA_payload("IKE responder",
				 &md->chain[NEXT_PAYLOAD_v2SA]->pbs,
				 /*expect_ike*/ true,
				 /*expect_spi*/ false,
				 /*expect_accepted*/ false,
				 /*limit-logging*/is_opportunistic(c),
				 &ike->sa.st_v2_accepted_proposal,
				 ike_proposals, verbose);
	if (n != v2N_NOTHING_WRONG) {
		pexpect(ike->sa.st_sa_role == SA_RESPONDER);
		record_v2N_response(ike->sa.logger, ike, md,
				    n, empty_shunk,
				    UNENCRYPTED_PAYLOAD);
		/*
		 * STF_FATAL will send the recorded message and then
		 * kill the IKE SA.  Should it instead zombify the IKE
		 * SA so that retransmits get a response?
		 */
		return STF_FATAL;
	}

	vdbg_ikev2_proposal(verbose, "accepted IKE proposal",
			    ike->sa.st_v2_accepted_proposal);

	/*
	 * Convert what was accepted to internal form and apply some
	 * basic validation.  If this somehow fails (it shouldn't but
	 * ...), drop everything.
	 */
	if (!ikev2_proposal_to_trans_attrs(ike->sa.st_v2_accepted_proposal,
					   &ike->sa.st_oakley, ike->sa.logger)) {
		llog_sa(RC_LOG, ike, "IKE responder accepted an unsupported algorithm");
		/* STF_INTERNAL_ERROR doesn't delete ST */
		return STF_FATAL;
	}

	/*
	 * Check that the MODP group in the payload matches the
	 * accepted proposal, and if it does, read it in.
	 */
	if (!v2_accept_ke_for_proposal(ike, &ike->sa, md,
				       ike->sa.st_oakley.ta_dh,
				       UNENCRYPTED_PAYLOAD)) {
		/*
		 * STF_FATAL will send the recorded message and then
		 * kill the IKE SA.  Should it instead zombify the IKE
		 * SA so that retransmits get a response?
		 */
		return STF_FATAL;
	}

	/* extract results */
	ike->sa.st_v2_ike_fragmentation_enabled =
		accept_v2_notification(v2N_IKEV2_FRAGMENTATION_SUPPORTED,
				       ike->sa.logger, md, c->config->ike_frag.allow);

	ike->sa.st_v2_ike_intermediate.enabled =
		accept_v2_notification(v2N_INTERMEDIATE_EXCHANGE_SUPPORTED,
				       ike->sa.logger, md, c->config->intermediate);

	ike->sa.hidden_variables.st_v2_child_pfs_info_supported =
		accept_v2_notification(v2N_CHILD_SA_PFS_INFO_SUPPORTED,
				       ike->sa.logger, md, config_setup_yn(KYN_CHILD_SA_PFS_INFO_SUPPORTED));

	bool ppk_ike_auth_enabled =
		accept_v2_notification(v2N_USE_PPK, ike->sa.logger,
				       md, c->config->ppk.allow);
	bool ppk_ike_intermediate_enabled =
		accept_v2_notification(v2N_USE_PPK_INT, ike->sa.logger,
				       md, c->config->ppk.allow);

	/* PPK (RFC8784 + draft-ietf-ipsecme-ikev2-qr-alt-04) logic */
	if (ike->sa.st_v2_ike_intermediate.enabled && ppk_ike_intermediate_enabled) {
		ike->sa.st_v2_ike_ppk = PPK_IKE_INTERMEDIATE;
	} else if (ppk_ike_auth_enabled) {
		ike->sa.st_v2_ike_ppk = PPK_IKE_AUTH;
	} else {
		ike->sa.st_v2_ike_ppk = PPK_DISABLED;
	}

	if (c->config->ppk.insist && ike->sa.st_v2_ike_ppk == PPK_DISABLED) {
		record_v2N_response(ike->sa.logger, ike, md,
				    v2N_NO_PROPOSAL_CHOSEN, empty_shunk,
				    UNENCRYPTED_PAYLOAD);
		llog_sa(RC_LOG, ike,
			"connection has ppk=insist but peer does not support PPK");
		return STF_FATAL;
	}

	ike->sa.st_seen_redirect_sup = (md->v2N_status[v2N_status_REDIRECTED_FROM] != NULL ||
					md->v2N_status[v2N_status_REDIRECT_SUPPORTED] != NULL);

	ike->sa.st_v2_full_transcript_auth =
		accept_v2_notification(v2N_IKE_SA_INIT_FULL_TRANSCRIPT_AUTH,
				       ike->sa.logger, md,
				       full_transcript_auth_policy(c) != YNA_NO);

	if (full_transcript_auth_policy(c) == YNA_YES &&
	    !ike->sa.st_v2_full_transcript_auth) {
		record_v2N_response(ike->sa.logger, ike, md,
				    v2N_NO_PROPOSAL_CHOSEN, empty_shunk,
				    UNENCRYPTED_PAYLOAD);
		llog_sa(RC_LOG, ike,
			"ike-sa-init-full-transcript-auth=yes is required but peer does not support it");
		return STF_FATAL;
	}

	ike->sa.st_v2_separate_transports =
		accept_v2_notification(v2N_SEPARATE_TRANSPORTS,
				       ike->sa.logger, md,
				       c->config->separate_transports != YNA_NO);

	if (c->config->separate_transports == YNA_YES &&
	    !ike->sa.st_v2_separate_transports) {
		record_v2N_response(ike->sa.logger, ike, md,
				    v2N_NO_PROPOSAL_CHOSEN, empty_shunk,
				    UNENCRYPTED_PAYLOAD);
		llog_sa(RC_LOG, ike,
			"separate-transports=yes is required but peer does not support it");
		return STF_FATAL;
	}

	/*
	 * Responder: check v2N_NAT_DETECTION_DESTINATION_IP or/and
	 * v2N_NAT_DETECTION_SOURCE_IP.
	 *
	 *   2.23.  NAT Traversal
	 *
	 *   The IKE initiator MUST check the NAT_DETECTION_SOURCE_IP
	 *   or NAT_DETECTION_DESTINATION_IP payloads if present, and
	 *   if they do not match the addresses in the outer packet,
	 *   MUST tunnel all future IKE and ESP packets associated
	 *   with this IKE SA over UDP port 4500.
	 *
	 * Since this is the responder, there's really not much to do.
	 * It is the initiator that will switch to port 4500 (float
	 * away) when necessary.
	 */

	detect_ikev2_nat(ike, md);

	if (nat_traversal_detected(&ike->sa)) {
		ldbg(ike->sa.logger, "NAT: responder so initiator gets to switch ports");
		/* should this check that a port is available? */
	}

	if (!save_v2N_SIGNATURE_HASH_ALGORITHMS(ike, md)) {
		record_v2N_response(ike->sa.logger, ike, md,
				    v2N_INVALID_SYNTAX, empty_shunk,
				    UNENCRYPTED_PAYLOAD);
		/*
		 * STF_FATAL will send the recorded
		 * message and then kill the IKE SA.
		 * Should it instead zombify the IKE
		 * SA so that retransmits get a
		 * response?
		 */
		return STF_FATAL;
	}

	/* calculate the nonce and the KE */
	submit_ke_and_nonce(/*callback*/&ike->sa, /*task*/&ike->sa, md,
			    ike->sa.st_oakley.ta_dh,
			    process_v2_IKE_SA_INIT_request_continue,
			    /*detach_whack*/false, HERE);
	return STF_SUSPEND;
}

stf_status process_v2_IKE_SA_INIT_request_continue(struct state *ike_st,
						   struct msg_digest *md,
						   struct dh_local_secret *local_secret,
						   chunk_t *nonce)
{
	struct ike_sa *ike = pexpect_ike_sa(ike_st);
	pexpect(ike->sa.st_sa_role == SA_RESPONDER);
	pexpect(v2_msg_role(md) == MESSAGE_REQUEST); /* i.e., MD!=NULL */
	pexpect(ike->sa.st_state == &state_v2_UNSECURED_R);
	ldbg(ike->sa.logger, "%s() for "PRI_SO" %s: calculated ke+nonce, sending R1",
	     __func__, pri_so(ike->sa.st_serialno), ike->sa.st_state->name);

	struct connection *c = ike->sa.st_connection;

	/* note that we don't update the state here yet */

	/* Record first packet for later checking of signature.  */
	save_first_inbound_ikev2_packet("IKE_SA_INIT request",
					ike, md);

	/* make sure HDR is at start of a clean buffer */

	struct v2_message response;
	if (!open_v2_message("IKE_SA_INIT response",
			     ike, ike->sa.logger, md/*response*/,
			     ISAKMP_v2_IKE_SA_INIT,
			     reply_buffer, sizeof(reply_buffer),
			     &response, UNENCRYPTED_PAYLOAD)) {
		return STF_INTERNAL_ERROR;
	}

	/* start of SA out */
	{
		/*
		 * Since this is the initial IKE exchange, the SPI is
		 * emitted as part of the packet header and not as
		 * part of the proposal.  Hence the NULL SPI.
		 */
		passert(ike->sa.st_v2_accepted_proposal != NULL);
		if (!emit_v2SA_proposal(response.pbs, ike->sa.st_v2_accepted_proposal,
					null_shunk/*IKE has no SPI*/)) {
			ldbg(ike->sa.logger, "problem emitting accepted proposal");
			return STF_INTERNAL_ERROR;
		}
	}

	/* Ni in */
	if (!accept_v2_nonce(ike->sa.logger, md, &ike->sa.st_ni, "Ni")) {
		/*
		 * Presumably not our fault.  Syntax errors kill the
		 * family, hence FATAL.
		 */
		record_v2N_response(ike->sa.logger, ike, md,
				    v2N_INVALID_SYNTAX, empty_shunk/*no-data*/,
				    UNENCRYPTED_PAYLOAD);
		return STF_FATAL;
	}

	/* ??? from here on, this looks a lot like the end of ikev2_parent_outI1_common */

	/*
	 * Unpack and send KE
	 *
	 * Pass the crypto helper's oakley group so that it is
	 * consistent with what was unpacked.
	 *
	 * IKEv2 code (arguably, incorrectly) uses st_oakley.ta_dh to
	 * track the most recent KE sent out.  It should instead be
	 * maintaining a list of KEs sent out (so that they can be
	 * reused should the initial responder flip-flop) and only set
	 * st_oakley.ta_dh once the proposal has been accepted.
	 */
	pexpect(ike->sa.st_oakley.ta_dh == dh_local_secret_desc(local_secret));
	unpack_KE_from_helper(&ike->sa, local_secret, &ike->sa.st_gr);
	if (!emit_v2KE(HUNK_AS_SHUNK(&ike->sa.st_gr), dh_local_secret_desc(local_secret), response.pbs)) {
		return STF_INTERNAL_ERROR;
	}

	/* send NONCE */
	unpack_nonce(&ike->sa.st_nr, nonce);
	{
		struct pbs_out pb;
		struct ikev2_generic in = {
			.isag_critical = build_ikev2_critical(false, ike->sa.logger),
		};

		if (!pbs_out_struct(response.pbs, in, &ikev2_nonce_desc, &pb) ||
		    !pbs_out_hunk(&pb, ike->sa.st_nr, "IKEv2 nonce"))
			return STF_INTERNAL_ERROR;

		close_pbs_out(&pb);
	}

	/* Send fragmentation support notification response? */
	if (ike->sa.st_v2_ike_fragmentation_enabled) {
		if (!emit_v2N(v2N_IKEV2_FRAGMENTATION_SUPPORTED, response.pbs))
			return STF_INTERNAL_ERROR;
	}

	/* Send INTERMEDIATE_EXCHANGE_SUPPORTED Notify payload */
	if (ike->sa.st_v2_ike_intermediate.enabled) {
		if (!emit_v2N(v2N_INTERMEDIATE_EXCHANGE_SUPPORTED, response.pbs)) {
			return STF_INTERNAL_ERROR;
		}
	}

	/* Send CHILD_SA_PFS_INFO_SUPPORTED Notify payload (draft-ietf-ipsecme-child-pfs-info) */
	if (ike->sa.hidden_variables.st_v2_child_pfs_info_supported) {
		if (!emit_v2N(v2N_CHILD_SA_PFS_INFO_SUPPORTED, response.pbs)) {
			return STF_INTERNAL_ERROR;
		}
	}

	/* Send USE_PPK / USE_PPK_INT Notify payload */
	if (ike->sa.st_v2_ike_ppk == PPK_IKE_AUTH) {
		if (!emit_v2N(v2N_USE_PPK, response.pbs))
			return STF_INTERNAL_ERROR;
	} else if (ike->sa.st_v2_ike_ppk == PPK_IKE_INTERMEDIATE) {
		if (!emit_v2N(v2N_USE_PPK_INT, response.pbs))
			return STF_INTERNAL_ERROR;
	}

	if (full_transcript_auth_policy(c) != YNA_NO) {
		if (!emit_v2N(v2N_IKE_SA_INIT_FULL_TRANSCRIPT_AUTH, response.pbs))
			return STF_INTERNAL_ERROR;
	}

	if (ike->sa.st_v2_separate_transports) {
		if (!emit_v2N(v2N_SEPARATE_TRANSPORTS, response.pbs))
			return STF_INTERNAL_ERROR;
	}

	/*
	 * Always? send the responder's SIGNATURE_HASH_ALGORITHMS
	 * notification.
	 */
	switch (ikev2_signature_hash_algorithms) {
	case YNA_YES:
		ldbg(ike->sa.logger, "send-signature-hash_algorithms? YES");
		if (!emit_v2N_SIGNATURE_HASH_ALGORITHMS(response.pbs)) {
			return STF_INTERNAL_ERROR;
		}
		break;
	case YNA_NO:
		ldbg(ike->sa.logger, "send-signature-hash_algorithms? NO");
		break;
	case YNA_AUTO:
		if (ike->sa.st_seen_hashnotify ||
		    authby_has_v2AUTH_digsig_payload(c->local->host.config->authby) ||
		    authby_has_v2AUTH_digsig_payload(c->remote->host.config->authby)) {
			ldbg(ike->sa.logger, "send-signature-hash_algorithms=auto? YES");
			if (!emit_v2N_SIGNATURE_HASH_ALGORITHMS(response.pbs)) {
				return STF_INTERNAL_ERROR;
			}
			break;
		}
		ldbg(ike->sa.logger, "send-signature-hash_algorithms=auto? NO");
		break;
	case YNA_UNSET:
		bad_case(ikev2_signature_hash_algorithms);
	}

	/* Send the responder's SUPPORTED_AUTH_METHODS notification */
	if (c->config->host.send_supported_auth_methods) {
		if (ike->sa.st_v2_ike_intermediate.enabled) {
			if (!emit_v2N(v2N_SUPPORTED_AUTH_METHODS, response.pbs)) {
				return STF_INTERNAL_ERROR;
			}
			ike->sa.st_supported_auth_methods_intermediate = true;
		} else if (!emit_v2N_SUPPORTED_AUTH_METHODS(ike, response.pbs)) {
			return STF_INTERNAL_ERROR;
		}
	}

	/* Send NAT-T Notify payloads */
	if (!ikev2_out_nat_v2n(response.pbs, &ike->sa, &ike->sa.st_ike_spis.responder)) {
		return STF_INTERNAL_ERROR;
	}

	if (impair.childless_ikev2_supported) {
		llog(IMPAIR_STREAM, ike->sa.logger, "omitting CHILDESS_IKEV2_SUPPORTED notify");
	} else {
		if (!emit_v2N(v2N_CHILDLESS_IKEV2_SUPPORTED, response.pbs)) {
			return STF_INTERNAL_ERROR;
		}
		ike->sa.st_v2_childless_ikev2_supported = true;
	}

	/* something the other end won't like */

	/* send CERTREQ */

	if (need_v2CERTREQ_in_IKE_SA_INIT_response(ike)) {
		ldbg(ike->sa.logger, "going to send a certreq");
		emit_v2CERTREQ(ike, response.pbs);
	}

	if (c->config->host.send_vendorid) {
		if (!emit_v2V(response.pbs, config_setup_vendorid()))
			return STF_INTERNAL_ERROR;
	}

	if (c->config->host.send_vid_fake_strongswan) {
		if (!emit_v2VID(response.pbs, VID_STRONGSWAN))
			return STF_INTERNAL_ERROR;
	}

	/*
	 * Announce to the world that this end likes NULL
	 * authentication (either accepts NULL authentication or is
	 * going to use to authenticate).
	 *
	 * XXX: is announcing to the world that this end accepts NULL
	 * authentication really a good idea?
	 *
	 * XXX: should this check POLICY_OPPORTUNISTIC?
	 */
	if (authby_has(c->local->host.config->authby, AUTH_NULL) ||
	    authby_has(c->remote->host.config->authby, AUTH_NULL)) {
		if (!emit_v2VID(response.pbs, VID_OPPORTUNISTIC))
			return STF_INTERNAL_ERROR;
	}

	if (!close_and_record_v2_message(&response)) {
		return STF_INTERNAL_ERROR;
	}

	/* save packet for later signing */
	save_first_outbound_ikev2_packet("IKE_SA_INIT response",
					 ike, &response);

	return STF_OK;
}

/*
 *
 ***************************************************************
 *                       PARENT_inR1                       *****
 ***************************************************************
 *  -
 *
 *
 */
/* STATE_V2_IKE_SA_INIT_I: R1B --> I1B
 *                     <--  HDR, N
 * HDR, N(COOKIE), SAi1, KEi, Ni -->
 */

static stf_status resubmit_ke_and_nonce(struct ike_sa *ike)
{
	submit_ke_and_nonce(/*callback*/&ike->sa, /*task*/&ike->sa, /*no-md*/NULL,
			    ike->sa.st_oakley.ta_dh,
			    initiate_v2_IKE_SA_INIT_request_continue,
			    /*detach_whack*/false, HERE);
	return STF_SUSPEND;
}

stf_status process_v2_IKE_SA_INIT_response_v2N_INVALID_KE_PAYLOAD(struct ike_sa *ike,
								  struct child_sa *null_child,
								  struct msg_digest *md)
{
	struct connection *c = ike->sa.st_connection;
	pexpect(null_child == NULL);

	if (!PEXPECT(ike->sa.logger, md->v2N_error->payload.v2n.isan_type == v2N_INVALID_KE_PAYLOAD)) {
		return STF_INTERNAL_ERROR;
	}
	struct pbs_in invalid_ke_pbs = md->v2N_error->pbs;

	/* careful of DDOS, only log with debugging on? */
	/* we treat this as a "retransmit" event to rate limit these */
	if (!count_duplicate(&ike->sa, MAXIMUM_INVALID_KE_RETRANS)) {
		ldbg(ike->sa.logger, "ignoring received INVALID_KE packets - received too many (DoS?)");
		return STF_IGNORE;
	}

	/*
	 * There's at least this notify payload, is there more than
	 * one?
	 */
	if (md->chain[NEXT_PAYLOAD_v2N]->next != NULL) {
		ldbg(ike->sa.logger, "ignoring other notify payloads");
	}

	struct ikev2_suggested_kem sk;
	diag_t d = pbs_in_struct(&invalid_ke_pbs,
				 &ikev2_suggested_kem_desc,
				 &sk, sizeof(sk), NULL);
	if (d != NULL) {
		llog(RC_LOG, ike->sa.logger, "%s", str_diag(d));
		pfree_diag(&d);
		return STF_IGNORE;
	}

	pstats(invalidke_recv_s, sk.sk_kem);
	pstats(invalidke_recv_u, ike->sa.st_oakley.ta_dh->ikev2_alg_id);

	const struct ikev2_proposals *ike_proposals = c->config->v2_ike_proposals;
	if (!ikev2_proposals_include_kem(ike_proposals, sk.sk_kem)) {
		name_buf esb;
		llog_sa(RC_LOG, ike,
			"discarding unauthenticated INVALID_KE_PAYLOAD response to KEM %s; suggested KEM %s is not acceptable",
			ike->sa.st_oakley.ta_dh->common.fqn,
			str_enum_short(&ikev2_trans_type_ke_names, sk.sk_kem, &esb));
		return STF_IGNORE;
	}

	ldbg(ike->sa.logger, "Suggested modp group is acceptable");
	/*
	 * Since there must be a group object for every local
	 * proposal, and sg.sg_group matches one of the local proposal
	 * groups, a lookup of sg.sg_group must succeed.
	 */
	name_buf ignore;
	const struct ke_desc *new_ke_alg = ikev2_ke_desc(sk.sk_kem, &ignore);
	passert(new_ke_alg != NULL);
	llog_sa(RC_LOG, ike,
		"received unauthenticated INVALID_KE_PAYLOAD response to %s %s; resending with suggested %s",
		ike_alg_ke.story,
		ike->sa.st_oakley.ta_dh->common.fqn,
		new_ke_alg->common.fqn);
	ike->sa.st_oakley.ta_dh = new_ke_alg;
	/* wipe our mismatched KE */
	dh_local_secret_delref(&ike->sa.st_dh_local_secret, HERE);
	/*
	 * get a new KE
	 */
	schedule_reinitiate_v2_ike_sa_init(ike, resubmit_ke_and_nonce);
	return STF_OK;
}

/* STATE_V2_IKE_SA_INIT_I: R1 --> I2
 *                     <--  HDR, SAr1, KEr, Nr, [CERTREQ]
 * HDR, SK {IDi, [CERT,] [CERTREQ,]
 *      [IDr,] AUTH, SAi2,
 *      TSi, TSr}      -->
 */

static bool switch_v2_ike_sa_to_tcp(struct ike_sa *ike)
{
	const struct connection *c = ike->sa.st_connection;

	ip_endpoint remote_tcp =
		endpoint_from_address_protocol_port(endpoint_address(ike->sa.st_remote_endpoint),
						    &ip_protocol_tcp,
						    c->config->remote_tcpport);

	endpoint_buf eb;
	ldbg(ike->sa.logger,
	     "TCP: separate transports, switching "PRI_SO" to %s",
	     pri_so(ike->sa.st_serialno),
	     str_endpoint(&remote_tcp, &eb));

	/* create new-from-old first; must delref; blocking call */
	struct iface_endpoint *p =
		connect_to_tcp_endpoint(ike->sa.st_iface_endpoint->ip_dev,
					remote_tcp, ike->sa.logger);
	if (p == NULL) {
		return false;
	}

	iface_endpoint_delref(&ike->sa.st_iface_endpoint);
	ike->sa.st_iface_endpoint = p;
	ike->sa.st_remote_endpoint = remote_tcp;
	return true;
}

/*
 * XXX: there's a lot of code duplication between the IKE_AUTH and
 * IKE_INTERMEDIATE paths.
 */

stf_status process_v2_IKE_SA_INIT_response(struct ike_sa *ike,
					   struct child_sa *null_child UNUSED,
					   struct msg_digest *md)
{
	v2_notification_t n;
	struct connection *c = ike->sa.st_connection;
	struct verbose verbose = VERBOSE(DEBUG_STREAM, ike->sa.logger, NULL);

	/* for testing only */
	if (impair.send_no_ikev2_auth) {
		llog(IMPAIR_STREAM, ike->sa.logger, "SEND_NO_IKEV2_AUTH set - not sending IKE_AUTH packet");
		return STF_IGNORE;
	}

	/*
	 * if this connection has a newer Child SA than this state
	 * this negotiation is not relevant any more.  would this
	 * cover if there are multiple CREATE_CHILD_SA pending on this
	 * IKE negotiation ???
	 *
	 * XXX: this is testing for an IKE SA that's been superseded by
	 * a newer IKE SA (not child).  Suspect this is to handle a
	 * race where the other end brings up the IKE SA first?  For
	 * that case, shouldn't this state have been deleted?
	 *
	 * NOTE: a larger serialno does not mean superseded. crossed
	 * streams could mean the lower serial established later and is
	 * the "newest". Should > be replaced with !=   ?
	 */
	if (c->established_child_sa > ike->sa.st_serialno) {
		llog_sa(RC_LOG, ike,
			"state superseded by "PRI_SO", drop this negotiation",
			pri_so(c->established_child_sa));
		return STF_FATAL;
	}

	/*
	 * The responder really shouldn't be using 0 as its SPI
	 * (nothing in the RFC explicitly prohibits it though).
	 *
	 * Only allow when there's an impair.
	 */
	if (thingeq(md->hdr.isa_ike_responder_spi, zero_ike_spi)) {
		if (!impair.ike_responder_spi.enabled) {
			llog(RC_LOG, ike->sa.logger, "IKE_SA_INIT response has zero IKE SA Responder SPI; dropping packet");
			return STF_FATAL;
		}
		llog(IMPAIR_STREAM, ike->sa.logger, "IKE_SA_INIT response has zero IKE SA Responder SPI; allowing anyway");
	}

	/*
	 * XXX: this iteration over the notifies modifies state
	 * _before_ the code's committed to creating an SA.  Hack this
	 * by resetting any flags that might be set.
	 *
	 * XXX: comment is probably out-of-date as all fields always
	 * set.
	 */

	ike->sa.st_v2_childless_ikev2_supported =
		(impair.childless_ikev2_supported ? false :
		 md->v2N_status[v2N_status_CHILDLESS_IKEV2_SUPPORTED] != NULL);

	ike->sa.st_v2_full_transcript_auth =
		(full_transcript_auth_policy(c) != YNA_NO &&
		 md->v2N_status[v2N_status_IKE_SA_INIT_FULL_TRANSCRIPT_AUTH] != NULL);
	if (ike->sa.st_v2_full_transcript_auth) {
		ldbg(ike->sa.logger,
		     "responder accepted our proposed IKE_SA_INIT_FULL_TRANSCRIPT_AUTH notification");
	}

	if (full_transcript_auth_policy(c) == YNA_YES &&
	    !ike->sa.st_v2_full_transcript_auth) {
		llog_sa(RC_LOG, ike,
			"ike-sa-init-full-transcript-auth=yes is required but peer does not support it");
		return STF_FATAL;
	}

	ike->sa.st_v2_separate_transports =
		(c->config->separate_transports != YNA_NO &&
		 md->v2N_status[v2N_status_SEPARATE_TRANSPORTS] != NULL);
	if (ike->sa.st_v2_separate_transports) {
		ldbg(ike->sa.logger,
		     "responder accepted our proposed SEPARATE_TRANSPORTS notification");
	}

	if (c->config->separate_transports == YNA_YES &&
	    !ike->sa.st_v2_separate_transports) {
		llog_sa(RC_LOG, ike,
			"separate-transports=yes is required but peer does not support it");
		return STF_FATAL;
	}

	ike->sa.st_v2_ike_fragmentation_enabled =
		accept_v2_notification(v2N_IKEV2_FRAGMENTATION_SUPPORTED,
				       ike->sa.logger, md, c->config->ike_frag.allow);

	/*
	 * If we see the intermediate AND we are configured to use
	 * intermediate.
	 *
	 * For now, do only one Intermediate Exchange round and
	 * proceed with IKE_AUTH.
	 */
	ike->sa.st_v2_ike_intermediate.enabled =
		accept_v2_notification(v2N_INTERMEDIATE_EXCHANGE_SUPPORTED,
				       ike->sa.logger, md, c->config->intermediate);

	ike->sa.hidden_variables.st_v2_child_pfs_info_supported =
		accept_v2_notification(v2N_CHILD_SA_PFS_INFO_SUPPORTED,
				       ike->sa.logger, md, config_setup_yn(KYN_CHILD_SA_PFS_INFO_SUPPORTED));

	bool ppk_ike_auth_enabled =
		accept_v2_notification(v2N_USE_PPK, ike->sa.logger,
				       md, c->config->ppk.allow);
	bool ppk_ike_intermediate_enabled =
		accept_v2_notification(v2N_USE_PPK_INT, ike->sa.logger,
				       md, c->config->ppk.allow);

	/* PPK (RFC8784 + draft-ietf-ipsecme-ikev2-qr-alt-04) logic */
	if (ike->sa.st_v2_ike_intermediate.enabled && ppk_ike_intermediate_enabled) {
		ike->sa.st_v2_ike_ppk = PPK_IKE_INTERMEDIATE;
	} else if (ppk_ike_auth_enabled) {
		ike->sa.st_v2_ike_ppk = PPK_IKE_AUTH;
	} else {
		ike->sa.st_v2_ike_ppk = PPK_DISABLED;
	}

	if (c->config->ppk.insist && ike->sa.st_v2_ike_ppk == PPK_DISABLED) {
		llog_sa(RC_LOG, ike,
			"connection has ppk=insist but peer does not support PPK");
		return STF_FATAL;
	}

	if (!save_v2N_SIGNATURE_HASH_ALGORITHMS(ike, md)) {
		return STF_FATAL;
	}

	/*
	 * If we received an empty notification, we expect the responder to send
	 * the full notification in the intermediate exchange, otherwise
	 * we process the notification.
	 */
	if (md->v2N_status[v2N_status_SUPPORTED_AUTH_METHODS] != NULL) {
		if (pbs_left(&md->v2N_status[v2N_status_SUPPORTED_AUTH_METHODS]->pbs) == 0) {
			ike->sa.st_supported_auth_methods_intermediate = true;
		} else {
			if (!process_v2N_SUPPORTED_AUTH_METHODS(ike, &md->v2N_status[v2N_status_SUPPORTED_AUTH_METHODS]->pbs)) {
				return STF_FATAL;
			}
		}
	}

	/*
	 * the responder sent us back KE, Gr, Nr, and it's our time to calculate
	 * the shared key values.
	 */

	ldbg(ike->sa.logger, "ikev2 parent inR1: calculating g^{xy} in order to send I2");

	/* KE in */
	if (!extract_KE(&ike->sa, ike->sa.st_oakley.ta_dh, md)) {
		/*
		 * XXX: Initiator - so this code will not trigger a
		 * notify.  Since packet isn't trusted, should it be
		 * ignored?
		 *
		 * STF_FATAL will send the code down the retry path.
		 */
		return STF_FATAL;
	}

	/* Ni in */
	if (!accept_v2_nonce(ike->sa.logger, md, &ike->sa.st_nr, "Nr")) {
		/*
		 * Presumably not our fault.  Syntax errors in a
		 * response kill the family (and trigger no further
		 * exchange).
		 *
		 * STF_FATAL will send the code down the retry path.
		 */
		return STF_FATAL;
	}

	/* We're missing processing a CERTREQ in here */

	/* process and confirm the SA selected */
	{
		/* SA body in and out */
		struct payload_digest *const sa_pd =
			md->chain[NEXT_PAYLOAD_v2SA];
		const struct ikev2_proposals *ike_proposals = c->config->v2_ike_proposals;

		n = process_v2SA_payload("IKE initiator (accepting)",
					 &sa_pd->pbs,
					 /*expect_ike*/ true,
					 /*expect_spi*/ false,
					 /*expect_accepted*/ true,
					 /*limit-logging*/is_opportunistic(c),
					 &ike->sa.st_v2_accepted_proposal,
					 ike_proposals, verbose);
		if (n != v2N_NOTHING_WRONG) {
			ldbg(ike->sa.logger, "ikev2_parse_parent_sa_body() failed in ikev2_parent_inR1outI2()");
			/*
			 * STF_FATAL will send the code down the retry path.
			 */
			return STF_FATAL; /* initiator; no response */
		}

		if (!ikev2_proposal_to_trans_attrs(ike->sa.st_v2_accepted_proposal,
						   &ike->sa.st_oakley, ike->sa.logger)) {
			llog_sa(RC_LOG, ike,
				"IKE initiator proposed an unsupported algorithm");
			free_ikev2_proposal(&ike->sa.st_v2_accepted_proposal);
			passert(ike->sa.st_v2_accepted_proposal == NULL);
			/*
			 * Assume caller et.al. will clean up the
			 * reset of the mess?
			 *
			 * STF_FATAL will send the code down the retry path.
			 */
			return STF_FATAL;
		}
	}

	/* Record first packet for later checking of signature.  */
	save_first_inbound_ikev2_packet("IKE_SA_INIT response",
					ike, md);

	/*
	 * Initiator: check v2N_NAT_DETECTION_DESTINATION_IP or/and
	 * v2N_NAT_DETECTION_SOURCE_IP.
	 *
	 *   2.23.  NAT Traversal
	 *
	 *   The IKE initiator MUST check the NAT_DETECTION_SOURCE_IP
	 *   or NAT_DETECTION_DESTINATION_IP payloads if present, and
	 *   if they do not match the addresses in the outer packet,
	 *   MUST tunnel all future IKE and ESP packets associated
	 *   with this IKE SA over UDP port 4500.
	 *
	 * When detected, float to the NAT port as needed (*ikeport
	 * can't float but already supports NAT).  When the ports
	 * can't support NAT, give up.
	 */

	detect_ikev2_nat(ike, md);

	if (nat_traversal_detected(&ike->sa)) {
		if (!ikev2_natify_initiator_endpoints(ike, HERE)) {
			/* already logged */
			return STF_FATAL;
		}
		if (ike->sa.st_connection->config->nic_offload == NIC_OFFLOAD_PACKET) {
			llog_sa(RC_LOG, ike,
				"connection is NATed but nic-offload=packet does not support NAT");
			return STF_FATAL;
		}
	}

	if (ike->sa.st_v2_separate_transports &&
	    ike->sa.st_iface_endpoint->io->protocol == &ip_protocol_udp) {
		if (!switch_v2_ike_sa_to_tcp(ike)) {
			/* already logged */
			return STF_FATAL;
		}
	}

	/*
	 * Initiate the calculation of g^xy.
	 */

	submit_dh_shared_secret(/*callback*/&ike->sa, /*task*/&ike->sa, md,
				ike->sa.st_gr/*initiator needs responder KE*/,
				process_v2_IKE_SA_INIT_response_continue, HERE);
	return STF_SUSPEND;
}

stf_status process_v2_IKE_SA_INIT_response_continue(struct state *ike_sa,
						    struct msg_digest *md)
{
	struct ike_sa *ike = pexpect_ike_sa(ike_sa);

	/*
	 * The DH code should have filled this in.
	 */
	if (ike->sa.st_dh_shared_secret == NULL) {
		/*
		 * XXX: this is the initiator so returning a
		 * notification is kind of useless.
		 *
		 * STF_FATAL will send the code down the retry path.
		 */
		pstat_sa_failed(&ike->sa, REASON_CRYPTO_FAILED);
		return STF_FATAL;
	}

	/*
	 * Form and pass in the full SPI[ir] that will eventually be
	 * used by this IKE SA.  Only once DH has been computed and
	 * the SA is secure (but not authenticated) should the state's
	 * IKE SPIr be updated.
	 */

	pexpect(ike_spi_is_zero(&ike->sa.st_ike_spis.responder));
	ike->sa.st_ike_rekey_spis = (ike_spis_t) {
		.initiator = ike->sa.st_ike_spis.initiator,
		.responder = md->hdr.isa_ike_responder_spi,
	};

	if (!calc_v2_new_ike_keymat(ike, &ike->sa.st_ike_rekey_spis, HERE)) {
		/* already logged */
		return STF_FATAL;
	}

	/*
	 * All systems are go.
	 *
	 * Since DH succeeded, a secure (but unauthenticated) SA
	 * (channel) is available.  From this point on, should things
	 * go south, the state needs to be abandoned (but it shouldn't
	 * happen).
	 */

	/*
	 * Since systems are go, start updating the state, starting
	 * with SPIr.
	 */
	update_IKE_responder_SPI_on_initiator(ike, &md->hdr.isa_ike_responder_spi);

	/*
	 * Parse any CERTREQ in the IKE_SA_INIT response so that it is
	 * available to initiate_v2_IKE_AUTH_request() (possibly after
	 * several IKE_INTERMEDIATE exchanges).
	 */
	process_v2CERTREQ_payload(ike, md);

	/*
	 * The IKE_SA_INIT response has been processed, log completion
	 * and dispatch the next request.
	 */

	const struct v2_exchange *next_exchange =
		(next_is_ikev2_ike_intermediate_exchange(ike) ? &v2_IKE_INTERMEDIATE_exchange
		 : &v2_IKE_AUTH_exchange);
	return next_v2_exchange(ike, md, next_exchange, HERE);
}

static const struct v2_transition v2_IKE_SA_INIT_initiate_transition = {
	/* no state:   --> I1
	 * HDR, SAi1, KEi, Ni -->
	 */
	.story      = "initiating IKE_SA_INIT",
	.to = &state_v2_IKE_SA_INIT_I,
	.exchange = &v2_IKE_SA_INIT_exchange,
	.processor  = NULL, /* XXX: should be set */
	.llog_success = llog_success_ikev2_exchange_initiator,
	.timeout_event = EVENT_v2_RETRANSMIT,
};

static const struct v2_transition v2_IKE_SA_INIT_responder_transition[] = {
	/* no state: none I1 --> R1
	 *                <-- HDR, SAi1, KEi, Ni
	 * HDR, SAr1, KEr, Nr, [CERTREQ] -->
	 */
	{ .story      = "Respond to IKE_SA_INIT",
	  .to = &state_v2_IKE_SA_INIT_R,
	  .exchange = &v2_IKE_SA_INIT_exchange,
	  .recv_role  = MESSAGE_REQUEST,
	  .message_payloads.required = v2P(SA) | v2P(KE) | v2P(Ni),
	  .processor  = process_v2_IKE_SA_INIT_request,
	  .log_transition_start = true,
	  .llog_success = llog_success_process_v2_IKE_SA_INIT_request,
	  .timeout_event = EVENT_v2_DISCARD, },
};

static const struct v2_transition v2_IKE_SA_INIT_response_transition[] = {

	/* STATE_V2_IKE_SA_INIT_I: R1B --> I1B
	 *                     <--  HDR, N
	 * HDR, N, SAi1, KEi, Ni -->
	 */

	{ .story      = "received anti-DDOS COOKIE response; resending IKE_SA_INIT request with cookie payload added",
	  .to = &state_v2_IKE_SA_INIT_I0,
	  .exchange = &v2_IKE_SA_INIT_exchange,
	  .recv_role  = MESSAGE_RESPONSE,
	  .message_payloads.required = v2P(N),
	  .message_payloads.notification = v2N_COOKIE,
	  .processor  = process_v2_IKE_SA_INIT_response_v2N_COOKIE,
	  .llog_success = ldbg_success_ikev2,
	  .timeout_event = EVENT_v2_DISCARD, },

	{ .story      = "received INVALID_KE_PAYLOAD response; resending IKE_SA_INIT with new KE payload",
	  .to = &state_v2_IKE_SA_INIT_I0,
	  .exchange = &v2_IKE_SA_INIT_exchange,
	  .recv_role  = MESSAGE_RESPONSE,
	  .message_payloads.required = v2P(N),
	  .message_payloads.notification = v2N_INVALID_KE_PAYLOAD,
	  .processor  = process_v2_IKE_SA_INIT_response_v2N_INVALID_KE_PAYLOAD,
	  .llog_success = ldbg_success_ikev2,
	  .timeout_event = EVENT_v2_DISCARD, },

	{ .story      = "received REDIRECT response; resending IKE_SA_INIT request to new destination",
	  .to = &state_v2_IKE_SA_INIT_I0, /* XXX: never happens STF_SUSPEND */
	  .exchange = &v2_IKE_SA_INIT_exchange,
	  .recv_role  = MESSAGE_RESPONSE,
	  .message_payloads.required = v2P(N),
	  .message_payloads.notification = v2N_REDIRECT,
	  .processor  = process_v2_IKE_SA_INIT_response_v2N_REDIRECT,
	  .llog_success = ldbg_success_ikev2,
	  .timeout_event = EVENT_v2_DISCARD,
	},

	/* STATE_V2_IKE_SA_INIT_I: R1 --> I2
	 *                     <--  HDR, SAr1, KEr, Nr, [CERTREQ]
	 * HDR, SK {IDi, [CERT,] [CERTREQ,]
	 *      [IDr,] AUTH, SAi2,
	 *      TSi, TSr}      -->
	 */
	{ .story      = "Initiator: process IKE_SA_INIT reply, initiate IKE_AUTH or IKE_INTERMEDIATE",
	  .to = &state_v2_IKE_SA_INIT_IR, /* next exchange does IKE_AUTH | IKE_INTERMEDIATE */
	  .exchange = &v2_IKE_SA_INIT_exchange,
	  .recv_role  = MESSAGE_RESPONSE,
	  .message_payloads.required = v2P(SA) | v2P(KE) | v2P(Nr),
	  .message_payloads.optional = v2P(CERTREQ),
	  .processor  = process_v2_IKE_SA_INIT_response,
	  .llog_success = llog_success_process_v2_IKE_SA_INIT_response,
	  .timeout_event = EVENT_v2_DISCARD, /* timeout set by next transition */
	},

};

V2_STATE(IKE_SA_INIT_I0, "waiting for KE to finish",
	 CAT_IGNORE, /*secured*/false);

V2_STATE(IKE_SA_INIT_R, "sent IKE_SA_INIT response",
	 CAT_HALF_OPEN_IKE_SA, /*secured*/true,
	 &v2_IKE_AUTH_exchange,
	 &v2_IKE_INTERMEDIATE_exchange,
	 &v2_IKE_AUTH_EAP_start_exchange);

V2_EXCHANGE(IKE_SA_INIT, "",
	    CAT_HALF_OPEN_IKE_SA, CAT_OPEN_IKE_SA,
	    /*secured*/false,
	    /*llog-processing*/false,
	    &state_v2_IKE_SA_INIT_I0);

enum yna_options ikev2_signature_hash_algorithms;
enum yna_options ikev2_ike_sa_init_full_transcript_auth;
