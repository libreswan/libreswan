/* handle acquire (ondemand) from kernel, for libreswan
 *
 * Copyright (C) 1998-2010,2013 D. Hugh Redelmeier <hugh@mimosa.com>
 * Copyright (C) 2007 Michael Richardson <mcr@xelerance.com>
 * Copyright (C) 2007 Ken Bantoft <ken@xelerance.com>
 * Copyright (C) 2009 Stefan Arentz <stefan@arentz.ca>
 * Copyright (C) 2009-2010 David McCullough <david_mccullough@securecomputing.com>
 * Copyright (C) 2007-2011 Paul Wouters <paul@xelerance.com>
 * Copyright (C) 2010,2012 Avesh Agarwal <avagarwa@redhat.com>
 * Copyright (C) 2010 Tuomo Soini <tis@foobar.fi>
 * Copyright (C) 2012 Paul Wouters <paul@libreswan.org>
 * Copyright (C) 2012 Panagiotis Tamtamis <tamtamis@gmail.com>
 * Copyright (C) 2012-2019 Paul Wouters <pwouters@redhat.com>
 * Copyright (C) 2013 Antony Antony <antony@phenome.org>
 * Copyright (C) 2019-2023 Andrew Cagney <cagney@gnu.org>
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
 *
 */

#include "defs.h"
#include "acquire.h"

#include "log.h"
#include "kernel.h"
#include "orient.h"
#include "instantiate.h"
#include "initiate.h"
#include "state.h"
#include "connections.h"
#include "ikev2_create_child_sa.h"

/* (Possibly) Opportunistic Initiation:
 *
 * Knowing clients (single IP addresses), try to build a tunnel.  This
 * may involve discovering a gateway and instantiating an
 * Opportunistic connection.  Called when a packet is caught by a
 * %trap, or when whack --oppohere --oppothere is used.  It may turn
 * out that an existing or non-opporunistic connection can handle the
 * traffic.
 *
 * Most of the code will be restarted if an ADNS request is made to
 * discover the gateway.  The only difference between the first and
 * second entry is whether gateways_from_dns is NULL or not.
 *
 *	initiate_opportunistic: initial entrypoint
 *	continue_oppo: where we pickup when ADNS result arrives
 *	initiate_opportunistic_body: main body shared by above routines
 *	cannot_ondemand: a helper function to log a diagnostic
 *
 * This structure repeats a lot of code when the ADNS result arrives.
 * This seems like a waste, but anything learned the first time
 * through may no longer be true!
 *
 * After the first IKE message is sent, the regular state machinery
 * carries negotiation forward.
 */

static void cannot_ondemand(enum rc_type rc, const struct kernel_acquire *b, const char *ughmsg)
{
	LLOG_JAMBUF(RC_LOG, b->logger, buf) {
		jam(buf, "cannot ");
		jam_kernel_acquire(buf, b);
		jam(buf, ": %s", ughmsg);
	}
	whack_rc(rc, b->logger);

	if (b->by_acquire) {
		ldbg(b->logger, "initiate from acquire so kernel policy is assumed to already expire");
	} else {
		ldbg(b->logger, "initiate from whack so nothing to kernel policy to expire");
	}
}

/*
 * RFC 9611: handle a per-CPU on-demand ACQUIRE for CPU CPU_ID.
 *
 * If the connection has an established Initial Child SA, an Additional
 * Child SA bound to CPU_ID is negotiated and true returned. If there is
 * already a Child SA bound to CPU_ID (established or negotiated) also
 * return true because ACQUIRE is satisfied.
 *
 * When there is no established Initial Child SA to attach an Additional
 * Child SA to, false is returned.
 */
static bool create_additional_child_for_cpu(struct connection *cp,
					    uint32_t cpu_id,
					    struct logger *logger)
{
	struct ike_sa *ike = find_viable_parent_for_connection(cp);
	if (ike == NULL || !IS_PARENT_SA_ESTABLISHED(&ike->sa)) {
		return false;
	}

	struct child_sa *initial_child = find_v2_initial_child_sa(ike);
	if (initial_child == NULL) {
		/*
		 * The IKE SA is established but with no Child SA left, fall
		 * through so that the ACQUIRE triggers Child SA negotiation.
		 */
		llog(RC_LOG, logger,
		     "per-CPU ACQUIRE for CPU %u but there is no Initial Child SA; re-negotiating",
		     cpu_id);
		return false;
	}

	struct state_filter sf = {
		.clonedfrom = ike->sa.st_serialno,
		.search = {
			.order = NEW2OLD,
			.where = HERE,
		},
	};
	while (next_state(&sf)) {
		struct child_sa *child = IS_CHILD_SA(sf.st) ? pexpect_child_sa(sf.st) : NULL;
		if (child != NULL &&
		    child->sa.st_v2_resource_info.resource_type == RESOURCE_TYPE_CPU &&
		    child->sa.st_v2_resource_info.resource_id == cpu_id) {
			ldbg(logger,
			     "per-CPU ACQUIRE for CPU %u already has Child SA "PRI_SO"; ignoring",
			     cpu_id, pri_so(child->sa.st_serialno));
			return true;
		}
	}

	llog_sa(RC_LOG, initial_child,
		"creating on-demand Additional Child SA for CPU %u", cpu_id);
	submit_v2_CREATE_CHILD_SA_additional_child(ike, initial_child,
						   RESOURCE_TYPE_CPU, cpu_id);
	return true;
}

void initiate_ondemand(const struct kernel_acquire *b)
{
	threadtime_t inception = threadtime_start();

	if (impair.cannot_ondemand) {
		llog(IMPAIR_STREAM, b->logger, "cannot ondemand forced");
		return;
	}

	/*
	 * What connection shall we use?  First try for one that
	 * explicitly handles the clients.
	 */

	if (!b->packet.ip.is_set) {
		cannot_ondemand(RC_OPPOFAILURE, b, "impossible IP address");
		return;
	}

	/* XXX: shouldn't this have happened earlier? */
	if (thingeq(b->packet.src.bytes, b->packet.dst.bytes)) {
		/*
		 * NETKEY gives us acquires for our own IP. This code
		 * does not handle talking to ourselves on another ip.
		 */
		cannot_ondemand(RC_OPPOFAILURE, b, "acquire for our own IP address");
		return;
	}

	struct connection *c = NULL;

	/*
	 * Fast path: the kernel echoed our planted reqid in the
	 * ACQUIRE tmpl
	 */
	if (b->policy_id != 0 && b->sec_label.len == 0) {
		c = connection_by_reqid((reqid_t) b->policy_id);
		if (c != NULL && !oriented(c)) {
			/* defensive: treat as miss */
			c = NULL;
		}
		if (c != NULL) {
			ldbg(b->logger,
			     "reqid lookup matched connection %s (policy_id "PRI_REQID")",
			     c->name, pri_reqid((reqid_t) b->policy_id));
		}
	}

	if (c == NULL) {
		c = find_connection_for_packet(b->packet,
					       b->sec_label,
					       b->logger);
	}

	if (c == NULL) {
		/*
		 * No connection explicitly handles the clients and
		 * there are no Opportunistic connections -- whine and
		 * give up.  The failure policy cannot be gotten from
		 * a connection; we pick %pass.
		 */
		cannot_ondemand(RC_OPPOFAILURE, b, "no routed template covers this pair");
		return;
	}

	/* else C would not have been found */
	if (!PEXPECT(b->logger, oriented(c))) {
		return;
	}

	/*
	 * addref() or instantiate() C creating CP.  CP must be
	 * delref()ed.
	 */

	struct connection *cp =
		(is_labeled_template(c) ? labeled_template_instantiate(c, (c)->remote->host.addr, HERE) :
		 is_opportunistic_template(c) ? oppo_initiator_instantiate(c, b->packet, HERE) :
		 is_permanent(c) ? connection_addref(c, b->logger) :
		 is_instance(c) ? connection_addref(c, b->logger) /*valid?!?*/:
		 NULL);

	if (cp == NULL) {
		whack_attach(c, b->logger);
		LLOG_PEXPECT_JAMBUF(c->logger, HERE, buf) {
			jam_string(buf, "can't acquire (on-demand): ");
			jam_kernel_acquire(buf, b);
		}
		whack_detach(c, b->logger);
		return;
	}

	whack_attach(cp, b->logger);
	LLOG_JAMBUF(RC_LOG, cp->logger, buf) {
		jam_kernel_acquire(buf, b);
	}

	/*
	 * RFC 9611: per-CPU (per-resource) on-demand ACQUIRE.
	 *
	 * The kernel issued this ACQUIRE for a specific CPU that has no
	 * Child SA yet. If the connection already has an established Initial
	 * Child SA, negotiate an Additional Child SA bound to that CPU
	 * instead of bringing the connection up again.
	 */
	if (b->cpu_id != KERNEL_CPU_ID_NONE &&
	    connection_resource_type(cp) == RESOURCE_TYPE_CPU) {
		if (create_additional_child_for_cpu(cp, b->cpu_id, b->logger)) {
			whack_detach(cp, b->logger);
			connection_delref(&cp, b->logger);
			return;
		}
		/*
		 * Remember the CPU so that, once the Initial Child
		 * SA is up, only this CPU's Additional Child SA is
		 * created and not one for every CPU.
		 */
		if (b->cpu_id < PENDING_CPU_ACQUIRE_MAX) {
			cp->pending_cpu_acquire[b->cpu_id / 64] |= UINT64_C(1) << (b->cpu_id % 64);
		}
		ldbg(cp->logger,
		     "per-CPU ACQUIRE for CPU %u but no established Initial Child SA; bringing connection up",
		     b->cpu_id);
	} else if (!b->by_acquire) {
		/* whack --initiate: bring up everything */
		memset(cp->pending_cpu_acquire, 0, sizeof(cp->pending_cpu_acquire));
		cp->cpu_ondemand_initial = false;
	} else if (connection_resource_type(cp) == RESOURCE_TYPE_CPU) {
		struct ike_sa *ike = find_viable_parent_for_connection(cp);
		if (ike != NULL && IS_PARENT_SA_ESTABLISHED(&ike->sa) &&
		    find_v2_initial_child_sa(ike) != NULL) {
			ldbg(cp->logger, "generic ACQUIRE for established per-CPU connection; ignoring");
			whack_detach(cp, b->logger);
			connection_delref(&cp, b->logger);
			return;
		}
		/* first ACQUIRE: no SA yet so the kernel gives no CPU id */
		cp->cpu_ondemand_initial = true;
	}

	if (b->by_acquire) {
		if (cp->negotiating_child_sa != SOS_NOBODY) {
			ldbg(cp->logger,
			     "ACQUIRE for connection with in-progress child SA "PRI_SO": rekey already underway, ACQUIRE will be ignored",
			     pri_so(cp->negotiating_child_sa));
		}
	}

	const struct child_policy policy = child_sa_policy(cp);
	initiate(cp, &policy, SOS_NOBODY,
		 &inception, b->sec_label,
		 b->background, cp->logger,
		 INITIATED_BY_ACQUIRE,
		 HERE);

	whack_detach(cp, b->logger);
	connection_delref(&cp, b->logger);

}
