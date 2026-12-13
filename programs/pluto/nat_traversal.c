/* Libreswan NAT-Traversal
 *
 * Copyright (C) 2002-2003 Mathieu Lafon - Arkoon Network Security
 * Copyright (C) 2005-2007 Michael Richardson <mcr@xelerance.com>
 * Copyright (C) 2005 Ken Bantoft <ken@xelerance.com>
 * Copyright (C) 2006 Bart Trojanowski <bart@jukie.net>
 * Copyright (C) 2007-2010 Paul Wouters <paul@xelerance.com>
 * Copyright (C) 2009 Tuomo Soini <tis@foobar.fi>
 * Copyright (C) 2009 Gilles Espinasse <g.esp@free.fr>
 * Copyright (C) 2009 David McCullough <david_mccullough@securecomputing.com>
 * Copyright (C) 2011 Shinichi Furuso <Shinichi.Furuso@jp.sony.com>
 * Copyright (C) 2012 Avesh Agarwal <avagarwa@redhat.com>
 * Copyright (C) 2012 Paul Wouters <paul@libreswan.org>
 * Copyright (C) 2012-2019 Paul Wouters <pwouters@redhat.com>
 * Copyright (C) 2013-2019 D. Hugh Redelmeier <hugh@mimosa.com>
 * Copyright (C) 2014 Antony Antony <antony@phenome.org>
 * Copyright (C) 2019 Andrew Cagney <cagney@gnu.org>
 * Copyright (C) 2017 Mayank Totale <mtotale@gmail.com>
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
#include "log.h"
#include "state.h"
#include "nat_traversal.h"
#include "connections.h"
#include "ike_alg.h"
#include "ike_alg_hash.h"
#include "crypt_hash.h"
#include "ip_info.h"
#include "ip_encap.h"		/* for ip_encap_esp_in_{udp,tcp} */
#include "ip_protocol.h"	/* for ip_protocol_{tcp,udp} */
#include "send.h"
#include "iface.h"
#include "state_db.h"		/* for state_by_ike_spis() */
#include "show.h"

/* As per https://tools.ietf.org/html/rfc3948#section-4 */
#define DEFAULT_KEEP_ALIVE_SECS  20

deltatime_t nat_keepalive_period = DELTATIME_INIT(DEFAULT_KEEP_ALIVE_SECS);

void init_nat_traversal_timer(deltatime_t keep_alive, struct logger *logger)
{
	if (keep_alive.is_set) {
		/* truncate */
		if (deltatime_cmp(keep_alive, <, one_second)) {
			deltatime_buf db;
			llog(RC_LOG, logger,
			     "NAT-Traversal: ignoring too small keep-alive period %s (less than 1 second)",
			     str_deltatime(keep_alive, &db));
		} else if (deltatime_cmp(keep_alive, >, one_day)) {
			deltatime_buf db;
			llog(RC_LOG, logger,
			     "NAT-Traversal: ignoring too big keep-alive period %s (more than 1 day)",
			     str_deltatime(keep_alive, &db));
		} else {
			nat_keepalive_period = keep_alive;
		}
	}

	deltatime_buf db;
	llog(RC_LOG, logger, "NAT-Traversal: keep-alive period %ss",
	     str_deltatime(nat_keepalive_period, &db));
}

struct crypt_mac natd_hash_address_port(const struct hash_desc *hasher,
					const ike_spis_t *spis,
					const ip_address address,
					const ip_port port,
					struct logger *logger)
{
	/* only responder's IKE SPI can be zero */
	if (ike_spi_is_zero(&spis->initiator)) {
		ldbg(logger, "nat: IKE.SPIi is unexpectedly zero");
		/* presumably because it was impaired?!? */
		PEXPECT(logger, (impair.ike_initiator_spi.enabled &&
				 impair.ike_initiator_spi.value == 0));
	}
	if (ike_spi_is_zero(&spis->responder)) {
		/* IKE_SA_INIT exchange */
		ldbg(logger, "nat: IKE.SPIr is zero");
	}

	/*
	 * RFC 3947
	 *
	 *   HASH = HASH(IKE.SPIi | IKE.SPIr | IP | Port)
	 *
	 * All values in network order
	 */
	struct crypt_hash *ctx = crypt_hash_init("NATD", hasher, logger);

	crypt_hash_digest_thing(ctx, "IKE SPIi", spis->initiator);
	crypt_hash_digest_thing(ctx, "IKE SPIr", spis->responder);

	shunk_t ap = address_as_shunk(&address);
	crypt_hash_digest_hunk(ctx, "IP addr", ap);

	uint16_t np = nport(port);
	crypt_hash_digest_thing(ctx, "PORT", np);
	struct crypt_mac hash = crypt_hash_final_mac(&ctx);

	if (LDBGP(DBG_BASE, logger)) {
		LDBG_log(logger, "natd_hash: hasher=%p(%d)", hasher,
			 (int)hasher->hash_digest_size);
		LDBG_log(logger, "icookie:"); LDBG_thing(logger, spis->initiator);
		LDBG_log(logger, "rcookie:"); LDBG_thing(logger, spis->responder);
		LDBG_log(logger, "ip:"); LDBG_thing(logger, ap);
		LDBG_log(logger, "port:"); LDBG_thing(logger, np);
		LDBG_log(logger, "hash:"); LDBG_thing(logger, hash);
	}
	return hash;
}

struct crypt_mac natd_hash_endpoint(const struct hash_desc *hasher,
				    const ike_spis_t *spis,
				    const ip_endpoint endpoint,
				    struct logger *logger)
{
	return natd_hash_address_port(hasher, spis,
				      endpoint_address(endpoint),
				      endpoint_port(endpoint),
				      logger);
}

/*
 * XXX: FOUND_ME and FOUND_PEER are true when the hash in the NAT
 * detection payload that the peer computed for that end matches what
 * was computed locally (i.e., the end isn't behind a NAT).
 */

void detect_nat_common(struct ike_sa *ike,
		       const ip_endpoint sender,
		       bool found_me, bool found_peer)
{
	struct logger *logger = ike->sa.logger;
	ike->sa.hidden_variables.st_natd = ipv4_info.address.zero;

	/* update NAT-T settings for local policy */
	switch (ike->sa.st_connection->config->encapsulation) {
	case YNA_UNSET:
	case YNA_AUTO:
		ldbg(logger, "NAT_TRAVERSAL encaps using auto-detect");
		if (!found_me) {
			ldbg(logger, "NAT_TRAVERSAL this end is behind NAT");
			ike->sa.hidden_variables.st_nated_host = true;
			ike->sa.hidden_variables.st_natd = endpoint_address(sender);
		} else {
			ldbg(logger, "NAT_TRAVERSAL this end is NOT behind NAT");
		}

		if (!found_peer) {
			endpoint_buf b;
			ldbg(logger, "NAT_TRAVERSAL that end is behind NAT %s",
			     str_endpoint(&sender, &b));
			ike->sa.hidden_variables.st_nated_peer = true;
			ike->sa.hidden_variables.st_natd = endpoint_address(sender);
		} else {
			ldbg(logger, "NAT_TRAVERSAL that end is NOT behind NAT");
		}
		break;

	case YNA_NO:
		ike->sa.hidden_variables.st_nat_traversal |= LEMPTY;
		ldbg(logger, "NAT_TRAVERSAL local policy prohibits encapsulation");
		break;

	case YNA_YES:
		ldbg(ike->sa.logger, "NAT_TRAVERSAL local policy enforces encapsulation");
		ike->sa.hidden_variables.st_nated_peer = true;
		ike->sa.hidden_variables.st_nated_host = true;
		ike->sa.hidden_variables.st_natd = endpoint_address(sender);
		break;
	}

	if (ike->sa.st_connection->config->nat_keepalive) {
		endpoint_buf b;
		ldbg(logger, "NAT_TRAVERSAL nat-keepalive enabled %s", str_endpoint(&sender, &b));
	}

}

bool nat_traversal_detected(const struct state *st)
{
	return (st->hidden_variables.st_nated_host ||
		st->hidden_variables.st_nated_peer);
}

bool esp_path_endpoints(const struct state *st,
			ip_endpoint *local, ip_endpoint *remote)
{
	if (st->st_iface_endpoint == NULL) {
		return false;
	}

	const struct state *ike = (IS_CHILD_SA(st) ? state_by_serialno(st->st_clonedfrom) : st);
	if (ike == NULL || !ike->st_v2_separate_transports) {
		return false;
	}

	if (st->st_iface_endpoint->io->protocol == &ip_protocol_udp) {
		/* IKE is still where ESP is */
		return false;
	}

	(*local) = endpoint_from_address_protocol_port(st->st_iface_endpoint->ip_dev->local_address,
						      &ip_protocol_udp,
						      ip_hport(NAT_IKE_UDP_PORT));
	(*remote) = endpoint_from_address_protocol_port(endpoint_address(st->st_remote_endpoint),
						       &ip_protocol_udp,
						       ip_hport(NAT_IKE_UDP_PORT));
	return true;
}

/*
 * NAT is checked first: ESP can only cross a NAT when UDP
 * encapsulated, so a detected NAT rules out sending ESP directly over
 * IP no matter what was negotiated.
 */

const struct ip_encap *child_esp_encap(const struct state *st)
{
	if (nat_traversal_detected(st)) {
		return &ip_encap_esp_in_udp;
	}

	const struct state *ike = (IS_CHILD_SA(st) ? state_by_serialno(st->st_clonedfrom) : st);
	if (ike != NULL && ike->st_v2_separate_transports) {
		return NULL;
	}

	if (st->st_iface_endpoint->io->protocol == &ip_protocol_tcp) {
		return &ip_encap_esp_in_tcp;
	}

	return NULL;
}

/*
 * Normally that is the state's own, but with separate transports it is
 * ESP's: the IKE SA may have moved onto TCP, which does nothing for
 * ESP's UDP mapping.
 */

void nat_traversal_send_keepalive(struct state *st, const char *where)
{
	ip_endpoint local, remote;
	if (esp_path_endpoints(st, &local, &remote)) {
		struct iface_endpoint *udp =
			find_iface_endpoint_by_local_endpoint(local);
		if (udp == NULL) {
			endpoint_buf lb;
			ldbg(st->logger, "NAT-keep-alive: no %s endpoint to send from",
			     str_endpoint(&local, &lb));
			return;
		}

		endpoint_buf rb;
		ldbg(st->logger, "ka_event: send NAT-KA for the ESP path to %s (state="PRI_SO")",
		     str_endpoint(&remote, &rb),
		     pri_so(st->st_serialno));
		send_keepalive_using_endpoint(st, udp, remote, where);
		iface_endpoint_delref(&udp);
		return;
	}

	/* send keep alive */
	endpoint_buf b;
	ldbg(st->logger, "ka_event: send NAT-KA to %s (state="PRI_SO")",
	     str_endpoint(&st->st_remote_endpoint, &b),
	     pri_so(st->st_serialno));
	send_keepalive_using_state(st, where);
}

/*
 * Find ISAKMP States with NAT-T and send keep-alive
 */

static bool need_nat_keepalive(struct state *st)
{
	const struct connection *c = st->st_connection;

	if (!c->config->nat_keepalive) {
		ldbg(st->logger, "NAT-keep-alive: not scheduled, nat-keepalive=no)");
		return false;
	}

	if (!st->hidden_variables.st_nated_host) {
		ldbg(st->logger, "NAT-keep-alive: not scheduled, not behind NAT");
		return false;
	}

	if (st->st_v2_separate_transports) {
		ldbg(st->logger, "NAT-keep-alive: scheduled for the ESP path, IKE is using %s",
		     st->st_iface_endpoint->io->protocol->name);
		return true;
	}

	/* XXX: .st_iface_endpoint, not c.interface - can be different */
	if (!st->st_iface_endpoint->io->send_keepalive) {
		ldbg(st->logger, "NAT-keep-alive: not scheduled, needed by %s protocol",
		     st->st_iface_endpoint->io->protocol->name);
		return false;
	}

	return true;
}

void schedule_v1_nat_keepalive(struct state *st)
{
	if (!need_nat_keepalive(st)) {
		return;
	}

	ldbg(st->logger, "NAT-keep-alive: scheduled, period %jds",
	     deltasecs(nat_keepalive_period));
	event_schedule(EVENT_v1_NAT_KEEPALIVE, nat_keepalive_period, st);
}


void schedule_v2_nat_keepalive(struct ike_sa *ike, where_t where)
{
	if (!need_nat_keepalive(&ike->sa)) {
		/* already logged */
		return;
	}

	/*
	 * In IKEv2 all messages go through the established IKE SA.
	 * Hence, expect this to be established, at least when first
	 * scheduling the timer.
	 *
	 * However, the responder calls this code early (before
	 * processing child payloads), which means it is not
	 * established.
	 */
	if (!IS_IKE_SA_ESTABLISHED(&ike->sa)) {
		ldbg(ike->sa.logger, "NAT-keep-alive: allowing non-established IKE SA when scheduling (responder yet to process Child payloads?) "PRI_WHERE,
		     pri_where(where));
	}

	/*
	 * crossing-streams can result in this established IKE SA is
	 * not being the most current.  That's OK.  Need to still keep
	 * NAT open so it can later shutdown.
	 */
	if (ike->sa.st_connection->established_ike_sa != ike->sa.st_serialno) {
		ldbg(ike->sa.logger, "NAT-keep-alive: allowing IKE SA crossing-stream with "PRI_SO" when scheduling "PRI_WHERE,
		     pri_so(ike->sa.st_connection->established_ike_sa),
		     pri_where(where));
	}

	ldbg(ike->sa.logger, "NAT-keep-alive: scheduled, period %jds",
	     deltasecs(nat_keepalive_period));
	event_schedule(EVENT_v2_NAT_KEEPALIVE, nat_keepalive_period, &ike->sa);
}

#ifdef USE_IKEv1
void event_v1_nat_keepalive(struct state *st)
{
	const struct connection *c = st->st_connection;
	/*
	 * For IKEv1, there can be orphaned IPsec SA's.  Since we are
	 * not checking the kernel we just have to always send the
	 * keepalive for all IPsec SAs.
	 *
	 * Older comment providing some backstory:
	 *
	 * ISAKMP SA and IPsec SA keepalives happen over the same
	 * port/NAT mapping.  If the ISAKMP SA is idle and triggers
	 * keepalives, we don't need to check IPsec SA's being idle.
	 * If we were to check IPsec SA, we could then also update the
	 * ISAKMP SA, but we think this is too expensive (call
	 * get_sa_bundle_info() to kernel _and_ find ISAKMP SA.
	 */
	if (!IS_IPSEC_SA_ESTABLISHED(st)) {
		ldbg(st->logger, "NAT-keep-alive: IPsec SA is not established");
		return;
	}

	if (c->established_child_sa != st->st_serialno) {
		ldbg(st->logger, "NAT-keep-alive: IPsec SA is not the current SA ("PRI_SO")",
		     pri_so(c->established_child_sa));
		return;
	}

	ldbg(st->logger, "NAT-keep-alive: sending keep-alive");
	nat_traversal_send_keepalive(st, "NAT-T Keep Alive");
}
#endif

void event_v2_nat_keepalive(struct ike_sa *ike)
{
	const struct connection *c = ike->sa.st_connection;

	/*
	 * In IKEv2 all messages go through the IKE SA.  Hence check
	 * its timers.
	 */
	if (!IS_IKE_SA_ESTABLISHED(&ike->sa)) {
		ldbg(ike->sa.logger, "NAT-keep-alive: skipping send, as IKE SA is not established");
		return;
	}

	if (c->established_ike_sa != ike->sa.st_serialno) {
		ldbg(ike->sa.logger, "NAT-keep-alive: skipping send, IKE SA is not current ("PRI_SO")",
		     pri_so(c->established_ike_sa));
		return;
	}

	/*
	 * If this IKE SA sent a packet recently, no need for anything
	 * eg, if short LIVENESS timers are used we can skip this.
	 */
	if (!is_monotime_epoch(ike->sa.st_v2_msgid_windows.last_sent) &&
	    deltasecs(monotime_diff(mononow(), ike->sa.st_v2_msgid_windows.last_sent)) < DEFAULT_KEEP_ALIVE_SECS) {
		ldbg(ike->sa.logger, "NAT-keep-alive: skipping send, IKE SA recently sent a request");
		return;
	}

	/*
	 * TODO or not?
	 *
	 * We could also check If there is IPsec SA encapsulation
	 * traffic, since then we also do not need to send keepalives,
	 * but that check is a little expensive as we have to find
	 * some/all IPsec states and ask the kernel, every 20s.
	 *
	 * XXX:
	 *
	 * But that call is being made every minute or so for
	 * LIVENESS, and it's NAT so probably not that many SAs, and
	 * finding the IKE SA is cheap.
	 */

	ldbg(ike->sa.logger, "NAT-keep-alive: sending keep-alive");
	nat_traversal_send_keepalive(&ike->sa, "NAT-T Keep Alive");
}

void show_setup_natt(struct show *s)
{
	show_separator(s);
	show(s, "nat-traversal: keep-alive=%jd, nat-ikeport=%d",
	     deltasecs(nat_keepalive_period), NAT_IKE_UDP_PORT);
}
