/*
 * ipseckey lookup for pluto.
 *
 * Copyright (C) 2017-2019 Antony Antony <antony@phenome.org>
 * Copyright (C) 2019 Andrew Cagney <cagney@gnu.org>
 * Copyright (C) 2019 Paul Wouters <pwouters@redhat.com>
 * Copyright (C) 2019 D. Hugh Redelmeier <hugh@mimosa.com>
 * Copyright (C) 2021 Daiki Ueno <dueno@redhat.com>
 * Copyright (C) 2021 Paul Wouters <paul.wouters@aiven.io>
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

#include <arpa/inet.h>	/* for inet_ntop */
#include <arpa/nameser.h>

#ifndef USE_UNBOUND
# error this file should only be compiled when USE_UNBOUND
#endif
#include <unbound.h>
#include <unbound-event.h>

#include "ttodata.h"
#include "ip_address.h"
#include "ip_info.h"
#include "id.h"

#include "defs.h"
#include "log.h"
#include "constants.h"	/* for demux.h */
#include "demux.h"	/* to get struct msg_digest */
#include "state.h"
#include "connections.h"
#include "dnssec.h"	/* for lswub_resolve_event_secure_kind */
#include "ikev2.h"
#include "ikev2_ipseckey.h"
#include "ikev2_ipseckey_dnsr.h"
#include "keys.h"
#include "secrets.h"
#include "ikev2_ike_auth.h"

static struct ub_ctx *ipseckey_unbound_ctx;

static void ikev2_ipseckey_log_dns_err(struct ike_sa *ike,
				       struct p_dns_req *dnsr,
				       const char *err)
{
	deltatime_t served_delta = realtime_diff(dnsr->done_time, dnsr->start_time);
	deltatime_buf db;
	llog_sa(RC_LOG, ike,
		"%s returned %s rr parse error %s elapsed time %s seconds",
		dnsr->log_buf,
		dnsr->rcode_name, err,
		str_deltatime(served_delta, &db));
}

static void add_dns_pubkeys_to_pluto(struct ike_sa *ike,
				     struct p_dns_req *dnsr,
				     struct dns_pubkey *dns_pubkeys,
				     struct verbose verbose)
{
	/* XXX: dnsr->logger, ike->sa.logger, and verbose.logger are the 'same' */
	vassert(dns_pubkeys != NULL);
	vassert(ike != NULL);

	const struct id *remote_id = &ike->sa.st_connection->remote->host.id;

	/* algorithm is hardcoded RSA -- PUBKEY_ALG_RSA */
	/* delete only once. then multiple keys could be added */
	delete_public_keys(&pluto_pubkeys, remote_id, &pubkey_type_rsa);

	realtime_t install_time = realnow();
	for (struct dns_pubkey *dns_pubkey = dns_pubkeys;
	     dns_pubkey != NULL; dns_pubkey = dns_pubkey->next) {

		/*
		 * RETRANSMIT_TIMEOUT_DEFAULT as min ttl so pubkey
		 * does not expire while negotiating
		 */

		uint32_t ttl = dns_pubkey->ttl;
		uint32_t ttl_used = max(ttl, (uint32_t)deltasecs(RETRANSMIT_TIMEOUT_DEFAULT));
		char ttl_buf[ULTOT_BUF + 32]; /* 32 is arbitrary */

		if (ttl_used == ttl) {
			snprintf(ttl_buf, sizeof(ttl_buf), "ttl %u", ttl);
		} else {
			snprintf(ttl_buf, sizeof(ttl_buf), "ttl %u ttl used %u",
				 ttl, ttl_used);
		}

		enum dns_auth_level al = dnsr->secure == UB_EVENT_SECURE ?
			DNSSEC_SECURE : DNSSEC_INSECURE;

		if (remote_id->kind == ID_FQDN) {
			id_buf thatidbuf;
			name_buf ab;
			vdbg("add IPSECKEY pluto as publickey %s %s %s",
			     str_id(remote_id, &thatidbuf),
			     ttl_buf, str_enum_long(&dns_auth_level_names, al, &ab));
		} else {
			id_buf thatidbuf;
			name_buf ab;
			vdbg("add IPSECKEY pluto as publickey %s dns query is %s %s %s",
			     str_id(remote_id, &thatidbuf),
			     dnsr->qname, ttl_buf,
			     str_enum_long(&dns_auth_level_names, al, &ab));
		}

		struct pubkey *pubkey = NULL; /*must-delref*/
		diag_t d = unpack_dns_pubkey(remote_id, /*dns_auth_level*/al,
					     dns_pubkey->algorithm_type,
					     install_time,
					     realtime_add(install_time, deltatime_from_seconds(ttl_used)),
					     ttl,
					     dns_pubkey->pubkey,
					     &pubkey,
					     dnsr->logger);
		if (d != NULL) {
			id_buf thatidbuf;
			vlog("add %s publickey failed, %s: %s",
			     str_id(remote_id, &thatidbuf),
			     dnsr->log_buf,
			     str_diag(d));
			pfree_diag(&d);
		}

		/* not replace! */
		add_pubkey(pubkey, &pluto_pubkeys); /*add-ref*/
		pubkey_delref(&pubkey);
	}
}

static void initiator_fetch_idr_ipseckey_continue(struct ike_sa *ike,
						  struct p_dns_req *dnsr)
{
	/*
	 * XXX:
	 *
	 * process_dnsr_resp() returns an error both when there's a
	 * parsing problem, and when DNSR contains no PUBKEYs.
	 *
	 * This doesn't help the Address Record code which just wants
	 * to know that DNSR was bad.
	 */
	err_t parse_err = process_dns_resp(ike, dnsr);
	if (parse_err != NULL) {
		ikev2_ipseckey_log_dns_err(ike, dnsr, parse_err);
	}

	bool larval = (dnsr->dns_status == DNS_LARVAL);

	if (dnsr->rcode == 0 &&
	    parse_err == NULL) {
		dnsr->dns_status = DNS_OK;
	} else {
#if 0
		/*
		 * XXX: initiator doesn't check address?  Must happen
		 * elsewhere.
		 *
		 * Hence no need to cancel other request.
		 */
		free_ipseckey_dns(&ike->sa.st_ipseckey.address_request);
#else
		PEXPECT(dnsr->logger, ike->sa.st_ipseckey.address_request == NULL);
#endif
		dnsr->dns_status = DNS_FATAL;
	}

	/*
	 * Never suspended - instant callback with value from the
	 * cache.  Hence, caller will free.
	 */
	if (larval) {
		PEXPECT(dnsr->logger, ike->sa.st_ipseckey.ipseckey_request == NULL);
		return;
	}

	/* this query is done no need to cancel it */
	PEXPECT(dnsr->logger, dnsr == ike->sa.st_ipseckey.ipseckey_request);
	dnsr->ub_async_id = 0;
	ike->sa.st_ipseckey.ipseckey_request = NULL;

	free_ipseckey_dns(&dnsr);
}

static void idi_ipseckey_resume_ike_sa(struct ike_sa *ike,
				       const struct p_dns_req *dnsr)
{
	bool err = (dnsr->dns_status != DNS_OK);
	ldbg(dnsr->logger, "resume id=%s err=%s", dnsr->qname, bool_str(err));
	stf_status status = dnsr->callback(ike, dnsr->md, err);
	complete_v2_state_transition(ike, dnsr->md, status);
}

static void idi_address_fetch_continue(struct ike_sa *ike,
				       struct p_dns_req *dnsr)
{
	/*
	 * XXX:
	 *
	 * In addition to returning an error when DNSR is invalid,
	 * process_dns_resp() returns an error when the DNSR does not
	 * contain pubkeys.
	 *
	 * Oops.
	 *
	 * Hence, ignore the error code, and check rcode!=0 below.
	 */
#if 0
	err_t *resp_err = process_dns_resp(ike, dnsr);
	if (resp_err != NULL) {
		ikev2_ipseckey_log_dns_err(ike, dnsr, resp_err);
	}
#else
	process_dns_resp(ike, dnsr);
#endif

	PEXPECT(dnsr->logger, dnsr->forward_address.ip.is_set);

	bool larval = (dnsr->dns_status == DNS_LARVAL);


	if (dnsr->rcode == 0 &&
	    dnsr->forward_address_valid) {
		address_buf ab;
		ldbg(dnsr->logger, "forward address %s validated",
		     str_address_sensitive(&dnsr->forward_address, &ab));
		dnsr->dns_status = DNS_OK;
	} else {
		address_buf ab;
		llog(RC_LOG, dnsr->logger,
		     "forward address %s validation failed %s",
		     str_address_sensitive(&dnsr->forward_address, &ab),
		     dnsr->log_buf);
		/* tells unbound to cancel the other request */
		free_ipseckey_dns(&ike->sa.st_ipseckey.ipseckey_request);
		dnsr->dns_status = DNS_FATAL;
	}

	/*
	 * Never suspended - instant callback with value from the
	 * cache.  Hence, caller will free.
	 */
	if (larval) {
		PEXPECT(dnsr->logger, ike->sa.st_ipseckey.address_request == NULL);
		return;
	}

	/* this query is done no need to cancel it */
	PEXPECT(dnsr->logger, dnsr == ike->sa.st_ipseckey.address_request);
	dnsr->ub_async_id = 0;
	ike->sa.st_ipseckey.address_request = NULL;

	/*
	 * Other request outstanding?
	 */
	if (ike->sa.st_ipseckey.ipseckey_request != NULL) {
		ldbg(dnsr->logger, "wait for IPSECKEY DNS response %s", dnsr->qname);
		/* wait for additional A/AAAA dns response */
		free_ipseckey_dns(&dnsr);
		return;
	}

	idi_ipseckey_resume_ike_sa(ike, dnsr);
	free_ipseckey_dns(&dnsr);
}

static void responder_fetch_idi_ipseckey_continue(struct ike_sa *ike,
						  struct p_dns_req *dnsr)
{
	/*
	 * XXX:
	 *
	 * process_dnsr_resp() returns an error both when there's a
	 * parsing problem, and when DNSR contains no PUBKEYs.
	 *
	 * This doesn't help the Address Record code which just wants
	 * to know that DNSR was bad.
	 */
	err_t parse_err = process_dns_resp(ike, dnsr);
	if (parse_err != NULL) {
		ikev2_ipseckey_log_dns_err(ike, dnsr, parse_err);
	}

	if (dnsr->rcode == 0 &&
	    parse_err == NULL) {
		dnsr->dns_status = DNS_OK;
	} else {
		/*
		 * Tell unbound to cancel the other request; if there
		 * is one.
		 */
		free_ipseckey_dns(&ike->sa.st_ipseckey.address_request);
		dnsr->dns_status = DNS_FATAL;
	}

	/*
	 * Never suspended - instant callback with value from the
	 * cache.  Hence, caller will free.
	 */
	if (ike->sa.st_ipseckey.ipseckey_request == NULL) {
		return;
	}

	/* this query is done no need to cancel it */
	PEXPECT(dnsr->logger, dnsr == ike->sa.st_ipseckey.ipseckey_request);
	dnsr->ub_async_id = 0;
	ike->sa.st_ipseckey.ipseckey_request = NULL;

	/*
	 * Other request outstanding?  Wait for that to finish.
	 */
	if (ike->sa.st_ipseckey.address_request != NULL) {
		ldbg(dnsr->logger, "wait for additional DNS A/AAAA check %s", dnsr->qname);
		/* wait for additional A/AAAA dns response */
		free_ipseckey_dns(&dnsr);
		return;
	}

	idi_ipseckey_resume_ike_sa(ike, dnsr);
	free_ipseckey_dns(&dnsr);
}

void ipseckey_request_callback(struct p_dns_req *dnsr)
{
 	dnsr->done_time = realnow();
 	ipseckey_dbg_dns_resp(dnsr);

	struct ike_sa *ike = ike_sa_by_serialno(dnsr->so_serial);
	if (ike == NULL) {
		/* IKE SA disappeared, hence no md, abort */
		deltatime_t served_delta = realtime_diff(dnsr->done_time,
							 dnsr->start_time);
		deltatime_buf db;
		llog(RC_LOG, dnsr->logger,
		     "the IKE SA "PRI_SO" is gone; %s returned %s elapsed time %s seconds",
		     pri_so(dnsr->so_serial),
		     dnsr->log_buf, dnsr->rcode_name,
		     str_deltatime(served_delta, &db));
		free_ipseckey_dns(&dnsr);
		return;
	}

	/*
	 * Danger; callee may free dnsr.
	 */
	dnsr->cb(ike, dnsr);
}

static err_t build_dns_name(struct jambuf *name_buf, const struct id *id)
{
	switch (id->kind) {
	case ID_IPV4_ADDR:
	case ID_IPV6_ADDR:
		jam_address_reversed(name_buf, &id->ip_addr);
		break;

	case ID_FQDN:
	{
		/*
		 * strip any and all trailing "." characters, then add
		 * just one
		 *
		 * id.name will have an extra @ as prefix
		 * (XXX: is this still relevant?)
		 */
		unsigned len = id->name.len;
		while (len > 0 && ((const char*)id->name.ptr)[len - 1] == '.')
			len--;
		/* stop at len, or any embedded '\0'; add the '.' */
		/* XXX: use jam_raw_bytes()? */
		jam(name_buf, "%.*s.", len, (const char *)id->name.ptr);
		break;
	}

	default:
		return "can only query DNS for IPSECKEY for ID that is a FQDN, IPV4_ADDR, or IPV6_ADDR";
	}

	if (!jambuf_ok(name_buf)) {
		return "FQDN is too long for domain name";
	}
	return NULL;
}

static struct p_dns_req *qry_st_init(struct ike_sa *ike,
				     struct msg_digest *md,
				     ldns_rr_type qtype,
				     dnsr_cb_fn dnsr_cb,
				     stf_status (*callback)(struct ike_sa *ike,
							    struct msg_digest *md,
							    bool err))
{
	struct id id = ike->sa.st_connection->remote->host.id;

	char qname[SWAN_MAX_DOMAIN_LEN];
	struct jambuf qbuf = ARRAY_AS_JAMBUF(qname);
	err_t err = build_dns_name(&qbuf, &id);
	if (err != NULL) {
		/* is there qtype to name lookup function */
		llog_sa(RC_LOG, ike,
			"could not build dns query name %s %d",
			err, qtype);
		return NULL;
	}

	struct p_dns_req *p = alloc_thing(struct p_dns_req, "id remote dns");
	p->ctx = ipseckey_unbound_ctx;
	p->so_serial = ike->sa.st_serialno;
	p->md = md_addref(md);
	p->callback = callback;
	p->logger = clone_logger(ike->sa.logger, HERE);
	p->qname = clone_str(qname, "dns qname");

	name_buf qb;
	p->log_buf = alloc_printf("IKEv2 DNS query -- %s IN %s --",
				  p->qname, str_ldns_rr_type(qtype, &qb));

	p->qclass = LDNS_RR_CLASS_IN; /* aka C_IN; aka ns_c_in */
	p->qtype = qtype;
	p->cb = dnsr_cb;

	p->next = pluto_dns_list;
	pluto_dns_list = p;

	return p;
}

static struct p_dns_req *ipseckey_qry_st_init(struct ike_sa *ike,
					      struct msg_digest *md,
					      dnsr_cb_fn dnsr_cb,
					      stf_status(*callback)(struct ike_sa *ike,
								    struct msg_digest *md,
								    bool err))
{
	/* hardcoded RR type to IPSECKEY AA_2017_03 */
	struct p_dns_req *p = qry_st_init(ike, md, LDNS_RR_TYPE_IPSECKEY, dnsr_cb, callback);
	if (p == NULL) {
		return NULL;
	}
	p->pubkeys_cb = add_dns_pubkeys_to_pluto;
	return p;
}

/*
 * On initiator fetch IPSECKEY for IDr.
 * Fetch ipseckey from dns for IKEv2 initiator from the reverse zone
 *  1. leftrsasigkey=%dnsondemand
 *
 * The returned public key(s) with ip, as keyid, will overwrite the public
 * key(s) in pluto's global public key store
 *
 * If DNS returns multiple IPSECKEY RR add all of keys, with same keyid.
 *
 * Note libunbound call back quirck, if the data is local or cached
 * the call back function will be called without returning.
 */

bool initiator_fetch_idr_ipseckey(struct ike_sa *ike)
{
	/* ask for the DNS's IPSECKEY */
	struct p_dns_req *dnsr = ipseckey_qry_st_init(ike, /*initiator:no-md*/NULL,
						      initiator_fetch_idr_ipseckey_continue,
						      NULL/*no-callback-for-ike*/); /* must save/free */
	if (dnsr == NULL) {
		return false;
	}

	dns_status ret = dns_qry_start(dnsr);
	if (ret == DNS_SUSPEND) {
		ike->sa.st_ipseckey.ipseckey_request = dnsr; /* saved */
		return true;	/* while querying IDr do not suspend */
	}

	free_ipseckey_dns(&dnsr); /* freed */
	return ret == DNS_OK;
}

/*
 * On responder query IPSECKEY for IDi, it could be FQDN or IP.
 * The returned ipsec key(s) will be added to public store, with keyid IDi.
 * New key(s) will overwrite any existing one(s) with same keyid in pluto's
 * global public key store.
 *
 * If DNS returns multiple IPSECKEY RR add all of keys, with same keyid.
 *
 * Note: libunbound call back quirck, if the data is local or cached
 * the call back function will be called without returning.
 */
dns_status responder_fetch_idi_ipseckey(struct ike_sa *ike, struct msg_digest *md,
					stf_status (*callback)(struct ike_sa *ike,
							       struct msg_digest *md,
							       bool err))
{
	struct verbose verbose  = VERBOSE(DEBUG_STREAM, ike->sa.logger, NULL);

	/* ask for the DNS's IPSECKEY */
	struct p_dns_req *dnsr_idi = ipseckey_qry_st_init(ike, md,
							  responder_fetch_idi_ipseckey_continue,
							  callback); /*must save/free*/

	if (dnsr_idi == NULL) {
		return DNS_FATAL;
	}

	const dns_status ret_idi = dns_qry_start(dnsr_idi);
	if (ret_idi != DNS_SUSPEND && ret_idi != DNS_OK) {
		free_ipseckey_dns(&dnsr_idi); /* freed */
		return ret_idi;
	}

	/*
	 * Resolve (save/free) DNSR_IDI BEFORE kicking off second
	 * query.
	 */
	if (ret_idi == DNS_SUSPEND) {
		ike->sa.st_ipseckey.ipseckey_request = dnsr_idi; /*saved*/
	} else {
		free_ipseckey_dns(&dnsr_idi); /*freed*/
	}
	dnsr_idi = NULL; /*saved|freed*/

	/* start second query? */
	if (ike->sa.st_connection->config->dns_match_id) {
		struct id id = ike->sa.st_connection->remote->host.id;
		if (id.kind == ID_FQDN) {
			const struct ip_info *afi = endpoint_info(ike->sa.st_remote_endpoint);
			if (vbad(afi == NULL)) {
				return DNS_FATAL;
			}

			/* ask for the DNS's IPv4 address */
			ldns_rr_type qtype = (afi == &ipv4_info ? LDNS_RR_TYPE_A :
					      afi == &ipv6_info ? LDNS_RR_TYPE_AAAA :
					      0);
			if (vbad(qtype == 0)) {
				return DNS_FATAL;
			}

			struct p_dns_req *dnsr_a = qry_st_init(ike, md, qtype,
							       idi_address_fetch_continue,
							       callback); /*must save/free*/
			if (dnsr_a == NULL) {
				return DNS_FATAL;
			}

			dnsr_a->forward_address = endpoint_address(ike->sa.st_remote_endpoint);
			const dns_status ret_a = dns_qry_start(dnsr_a);
			if (ret_a == DNS_SUSPEND) {
				ike->sa.st_ipseckey.address_request = dnsr_a;
				return DNS_SUSPEND;
			}

			free_ipseckey_dns(&dnsr_a); /*freed*/
			dnsr_a = NULL;
			if (ret_a != DNS_OK) {
				return ret_a;
			}
		}
	}

	pexpect(ret_idi == DNS_SUSPEND || ret_idi == DNS_OK);
	return ret_idi;
}

void init_ikev2_ipseckey(struct event_base *event_base,
			 struct logger *logger)
{
	ldbg(logger, "allocating ipseckey's unbound ctx");
	ipseckey_unbound_ctx = ub_ctx_create_event(event_base);
	if (ipseckey_unbound_ctx == NULL) {
		fatal(PLUTO_EXIT_UNBOUND_FAIL, logger, /*no-errno*/0,
		      "failed to initialize unbound libevent ABI, please recompile libunbound with libevent support or recompile libreswan without USE_UNBOUND");
	}

	unbound_ctx_config(ipseckey_unbound_ctx, dnssec_config_singleton(logger), logger);
}

void shutdown_ikev2_ipseckey(const struct logger *logger)
{
	ldbg(logger, "freeing ipseckey's unbound ctx");
	ub_ctx_delete(ipseckey_unbound_ctx);
	ipseckey_unbound_ctx = NULL;
}
