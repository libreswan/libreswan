/* getopt parsing, for libreswan
 *
 * Copyright (C) 2023,2024 Andrew Cagney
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

#include <stdlib.h>		/* for exit() */
#include <stdio.h>		/* for output */
#include <errno.h>

#include "optarg.h"

#include "sparse_names.h"
#include "passert.h"
#include "lswlog.h"
#include "ip_info.h"
#include "lmod.h"
#include "timescale.h"
#include "lswversion.h"
#include "binaryscale-iec-60027-2.h"
#include "lswalloc.h"

int optarg_index = -1;
unsigned verbose;

static bool options_extracted;
static char options[10];

/*
 * Return the index in OPTARG_OPTIONS of the entry that parses to C, or
 * -1 when there is none.
 *
 * Needed because getopt_long() only reports the index of a long option;
 * a short option is reported by its value alone.
 */
static int optarg_index_of(int c)
{
	for (int i = 0; optarg_options[i].name != NULL; i++) {
		if (optarg_options[i].val == c) {
			return i;
		}
	}
	return -1;
}

int optarg_getopt(struct logger *logger, int argc, char **argv)
{
	if (!options_extracted) {
		struct jambuf buf = ARRAY_AS_JAMBUF(options);
		for (const struct option *opt = optarg_options;
		     opt->name != NULL; opt++) {
			if (char_isprint(opt->val)) {
				switch (opt->has_arg) {
				case no_argument:
					jam(&buf,  "%c", opt->val);
					break;
				case optional_argument:
					jam(&buf,  "%c::", opt->val);
					break;
				case required_argument:
					jam(&buf,  "%c:",opt->val);
					break;
				default:
					bad_case(opt->has_arg);
				}
			}
		}
		PASSERT(logger, jambuf_ok(&buf));
	}

	while (true) {
		/*
		 * getopt_long() only records the index of a long option,
		 * so don't let a short option inherit the index of an
		 * earlier --option.
		 */
		int index = -1;
		int c = getopt_long(argc, argv, options, optarg_options, &index);
		if (c < 0) {
			return c;
		}
		switch (c) {
		case ':':	/* diagnostic already printed by getopt_long */
		case '?':	/* diagnostic already printed by getopt_long */
			llog(PRINTF_STREAM, logger, "For usage information: %s --help", argv[0]);
			exit(PLUTO_EXIT_FAIL);
		}
		if (index < 0) {
			/*
			 * A short option: getopt_long() only sets the
			 * index for a long option, so look the entry up
			 * by value instead of reading optarg_options[-1],
			 * which is outside the table.
			 */
			index = optarg_index_of(c);
			passert(index >= 0);
		}
		optarg_index = index;
		const char *optname = optarg_options[optarg_index].name;
		const char *optmeta = optname + strlen(optname);	/* at '\0?' */

		if (memeq(optmeta, METAOPT_IGNORE, 2)) {
			const char *release = optmeta + 2;
			llog(WARNING_STREAM, logger,
			     "ignoring option \"--%s\" that was removed in Libreswan %s", optname, release);
			continue;	/* ignore it! */
		}

		if (memeq(optmeta, METAOPT_FATAL, 2)) {
			const char *release = optmeta + 2;
			optarg_fatal(logger, "option \"--%s\" was removed in Libreswan %s", optname, release);
		}

		if (memeq(optmeta, METAOPT_REPLACE, 2)) {
			/* NEWNAME\nVERSION */
			shunk_t cursor = shunk1(optmeta + 2);
			char delim;
			shunk_t newname = shunk_token(&cursor, &delim, "\n");
			shunk_t release = cursor;
			LLOG_JAMBUF(WARNING_STREAM, logger, buf) {
				jam_string(buf, "option \"--");
				jam_string(buf, optname);
				jam_string(buf, "\" was replaced by \"--");
				jam_shunk(buf, newname);
				jam_string(buf, "\" in libreswan version ");
				jam_shunk(buf, release);
			}
#if 0
		} else if (memeq(optmeta, METAOPT_ALIAS, 2)) {
			/* do nothing */
#endif
		}

		if (c == 0) {
			/*
			 * Long option already handled by getopt_long.
			 */
			continue;
		}
		return c;
	}
}

/*
 * XXX: almost identical code lives in plutomain.c
 */

void optarg_fatal(const struct logger *logger, const char *fmt, ...)
{
	/*
	 * Not exit_pluto() or fatal() as pluto isn't yet up and
	 * running?
	 */
	passert(optarg_index >= 0);
	const struct option *option = &optarg_options[optarg_index];
	LLOG_JAMBUF(ERROR_STREAM, logger, buf) {
		jam_string(buf, "option --");
		jam_string(buf, option->name);
		switch (option->has_arg) {
		case required_argument:
			if (pexpect(optarg != NULL)) {
				jam_string(buf, " '");
				jam_string(buf, optarg);
				jam_string(buf, "'");
			}
			break;
		case optional_argument:
			if (optarg != NULL) {
				jam_string(buf, "='");
				jam_string(buf, optarg);
				jam_string(buf, "'");
			}
			break;
		case no_argument:
			if (pbad(optarg != NULL)) {
				jam_string(buf, " '");
				jam_string(buf, optarg);
				jam_string(buf, "'");
			}
			break;
		}
		jam_string(buf, " invalid, ");
		va_list ap;
		va_start(ap, fmt);
		jam_va_list(buf, fmt, ap);
		va_end(ap);
	}
	/* not exit_pluto as pluto isn't yet up and running? */
	exit(PLUTO_EXIT_FAIL);
}

struct line {
	char buf[72];
	struct jambuf jambuf;
};

static void add(struct line *line, const char *string)
{
	jam_string(&line->jambuf, string);
}

static void newline(FILE *stream, struct line *line)
{
	shunk_t buf = jambuf_as_shunk(&line->jambuf);
	if (!hunk_streq(buf, "\t")) {
		fprintf(stream, PRI_SHUNK"\n", pri_shunk(buf));
	}
	line->jambuf = ARRAY_AS_JAMBUF(line->buf);
	add(line, "\t");
}

void optarg_usage(const char *progname, const char *synopsys, const char *details)
{
	FILE *stream = stdout;

	struct line line = {
		.jambuf = ARRAY_AS_JAMBUF(line.buf),
	};

	add(&line, "Usage: ");
	add(&line, progname);
	if (strlen(synopsys) > 0) {
		add(&line, " [--options] ");
		add(&line, synopsys);
		newline(stream, &line);
	}

	for (const struct option *opt = optarg_options; opt->name != NULL; opt++) {

		const char *nm = opt->name;

		/*
		 * "\r\a\n\t<HEADING\0>"
		 *
		 * Experimental, is this portable?
		 */

		if (startswith(nm, METAOPT_HEADING)) {
			newline(stream, &line);
			/* now print any heading */
			nm += strlen(METAOPT_HEADING);
			if (strlen(nm) > 0) {
				fprintf(stream, "%s\n", nm);
			}
			continue;
		}

		/* parse '\0...' meta characters */
		const char *meta = nm + strlen(nm);

		if (memeq(meta, METAOPT_REPLACE, 2)) {
			/*
			 * Option has been replaced, don't show old
			 * name.
			 */
			continue;
		}

		if (memeq(meta, METAOPT_IGNORE, 2)) {
			/*
			 * Option is no longer valid, skip.
			 */
			continue;
		}

		if (memeq(meta, METAOPT_SILENT, 2)) {
			/*
			 * Option is just a common alias, skip.
			 */
			continue;
		}

		/* assume an option; more checks? */
		meta++; /* skip \0 */

		/* handle entry that forgot the argument */
		const char *argument = (*meta == '\0' ? "<argument>" : meta);

		char option[sizeof(line) - 1];
		struct jambuf buf = ARRAY_AS_JAMBUF(option);

		/* single character option */
		if (char_isprint(opt->val)) {
			newline(stream, &line);
			switch (opt->has_arg) {
			case no_argument:
				jam(&buf,  "[-%c]", opt->val);
				break;
			case optional_argument:
				jam(&buf,  "[-%c[%s]]", opt->val, argument);
				break;
			case required_argument:
				jam(&buf,  "[-%c %s]", opt->val, argument);
				break;
			default:
				bad_case(opt->has_arg);
			}
			jam(&buf, " ");
		}

		/* multi-character option */
		switch (opt->has_arg) {
		case no_argument:
			jam(&buf,  "[--%s]", nm);
			break;
		case optional_argument:
			jam(&buf,  "[--%s[=%s]]", nm, argument);
			break;
		case required_argument:
			jam(&buf,  "[--%s %s]", nm, argument);
			break;
		default:
			bad_case(opt->has_arg);
		}

		/* enough space? allow for separator, and null? */
		if (strlen(line.buf) + strlen(option) + 2 >= sizeof(line.buf)) {
			/* finish current line */
			newline(stream, &line);
		} else if (!streq(line.buf, "\t")) {
			add(&line, " ");
		}

		add(&line, option);
	}

	/* force flush */
	newline(stream, &line);

	if (details != NULL) {
		fprintf(stream, "%s", details);
	}

	fprintf(stream, "Libreswan %s\n", libreswan_version);
	exit(0);
}

/* return a non-empty string */
const char *optarg_nonempty(const struct logger *logger)
{
	const struct option *opt = &optarg_options[optarg_index];
	PEXPECT(logger, opt->has_arg == required_argument);
	if (optarg == NULL) {
		/* should not happen! */
		PEXPECT(logger, opt->has_arg == optional_argument);
		optarg_fatal(logger, "argument is missing");
	}
	if (strlen(optarg) == 0) {
		/* can't magic up a non-empty string so reject */
		optarg_fatal(logger, "must be non-empty");
	}
	return optarg; /* can't be empty, can't be NULL */
}

/* return a non-NULL string */
const char *optarg_empty(const struct logger *logger)
{
	const struct option *opt = &optarg_options[optarg_index];
	if (optarg == NULL) {
		/* turn missing argument into empty string */
		PEXPECT(logger, opt->has_arg == optional_argument);
		return "";
	}
	PEXPECT(logger, (opt->has_arg == optional_argument ||
			 opt->has_arg == required_argument));
	return optarg; /* could be empty, can't be NULL */
}

char *optarg_realpath(const struct logger *logger)
{
	/* can't be empty, can't be NULL */
	const char *path = optarg_nonempty(logger);
	char *freepath = realpath(path, NULL); /* must free(); not pfree() */
	if (freepath == NULL) {
		int error = errno; /*save value*/
		optarg_fatal(logger, "%s", strerror(error));
	}

	char *realpath = clone_str(freepath, "realpath");
	free(freepath); /* not pfree() */
	return realpath;
}

deltatime_t optarg_deltatime(const struct logger *logger)
{
	passert((optarg_options[optarg_index].has_arg == required_argument) ||
		(optarg_options[optarg_index].has_arg == optional_argument && optarg != NULL));
	deltatime_t deltatime;
	diag_t diag = ttodeltatime(shunk1(optarg), &deltatime);
	if (diag != NULL) {
		optarg_fatal(logger, "%s", str_diag(diag));
	}
	return deltatime;
}

uintmax_t optarg_uintmax(const struct logger *logger)
{
	passert((optarg_options[optarg_index].has_arg == required_argument) ||
		(optarg_options[optarg_index].has_arg == optional_argument && optarg != NULL));

	uintmax_t val;
	err_t err = shunk_to_uintmax(shunk1(optarg), NULL, /*base*/0, &val);
	if (err == NULL) {
		return val;
	}

	optarg_fatal(logger, "%s", err);
}

uintmax_t optarg_udp_bufsize(const struct logger *logger)
{
	uintmax_t u;
	diag_t d = tto_scaled_uintmax(shunk1(optarg), &u, &binary_byte_scales);
	if (d != NULL) {
		/* leaks D; oops */
		optarg_fatal(logger, "%s", str_diag(d));
	}
	/* allow zero as "disable" */
	if (u == 0) {
		return 0;
	}
	/* 64k is max size for UDP (ignoring huge IPv6 packets) */
	if (u > 0xffff) {
		optarg_fatal(logger, "too big, more than 64KiB");
	}
	if (u < 1500) {
		optarg_fatal(logger, "too small, less than 1500");
	}
	return u;
}

/*
 * Lookup OPTARG in NAMES.
 *
 * When optional_argument OPTARG is missing, return OPTIONAL (pass
 * optional=0 when required_argument).
 */

uintmax_t optarg_sparse(const struct logger *logger, unsigned optional, const struct sparse_names *names)
{
	if (optarg == NULL) {
		PEXPECT(logger, (optarg_options[optarg_index].has_arg == optional_argument ||
				 optarg_options[optarg_index].has_arg == no_argument));
		PEXPECT(logger, optional != 0);
		return optional;
	}

	PEXPECT(logger, (optarg_options[optarg_index].has_arg == optional_argument ||
			 optarg_options[optarg_index].has_arg == required_argument));
	/* stumble on */

	const struct sparse_name *name = sparse_lookup_by_name(names, shunk1(optarg));
	if (name == NULL) {
		JAMBUF(buf) {
			jam(buf, "'%s' is not recognised; valid arguments are ", optarg);
			jam_sparse_names_quoted(buf, names);
			optarg_fatal(logger, PRI_SHUNK, pri_shunk(jambuf_as_shunk(buf)));
		}
	}
	return name->value;
}

bool optarg_bool(const struct logger *logger)
{
	return (optarg_yn(logger, YN_YES) == YN_YES);
}

enum yn_options optarg_yn(const struct logger *logger, enum yn_options optional)
{
	return optarg_sparse(logger, optional, &yn_option_names);
}

enum yne_options optarg_yne(const struct logger *logger, enum yne_options optional)
{
	return optarg_sparse(logger, optional, &yne_option_names);
}

enum yna_options optarg_yna(const struct logger *logger, enum yna_options optional)
{
	return optarg_sparse(logger, optional, &yna_option_names);
}

/*
 * Addresses.
 */

void optarg_family(struct optarg_family *family, const struct ip_info *info)
{
	if (family != NULL && family->type == NULL) {
		family->type = info;
		family->used_by = optarg_options[optarg_index].name;
	}
}

ip_cidr optarg_cidr_num(const struct logger *logger, struct optarg_family *family)
{
	ip_cidr cidr;
	diag_t d = ttocidr_num(shunk1(optarg), family->type, &cidr);
	if (d != NULL) {
		optarg_fatal(logger, "%s", str_diag(d));
	}
	optarg_family(family, cidr_info(cidr));
	return cidr;
}

ip_address optarg_any(struct optarg_family *family)
{
	optarg_family(family, &ipv4_info);
	return family->type->address.zero;
}

ip_port optarg_port(const struct logger *logger)
{
	ip_port port;
	err_t err = ttoport(shunk1(optarg), &port);
	if (err != NULL) {
		optarg_fatal(logger, "%s", err);
	}
	return port;
}

unsigned optarg_ipproto(const struct logger *logger UNUSED)
{
	const struct ip_protocol *protocol;
	err_t err = ttoprotocol(shunk1(optarg), &protocol);
	if (err != NULL) {
		optarg_fatal(logger, "%s", err);
	}
	return protocol->ipproto;
}

void optarg_verbose(const struct logger *logger, lset_t start)
{
	verbose++;
	if (verbose == 1) {
		return;
	}

	const lset_t debugging[] = {
		start, DBG_base, DBG_all, DBG_tmi,
	};

	unsigned i = verbose - 2;
	if (start == LEMPTY) {
		/* skip start */
		i++;
	}

	if (i < elemsof(debugging)) {
		cur_debugging |= debugging[i];
	}

	/* logged when true; log once at end? */
	LDBGP_JAMBUF(DEBUG_STREAM, logger, buf) {
		jam_string(buf, "debugging: ");
		jam_lset(buf, &debug_names, cur_debugging);
	}
}

void optarg_debug_lmod(struct logger *logger,
		       enum optarg_debug debug,
		       lmod_t *mods)
{
	if (streq(optarg, "list") || streq(optarg, "help") || streq(optarg, "?")) {
		llog(PRINTF_STREAM, logger, "aliases:");
		for (struct lmod_alias *a = debug_lmod_info.aliases;
		     a->name != NULL; a++) {
			LLOG_JAMBUF(PRINTF_STREAM, logger, buf) {
				jam(buf, "  %s: ", a->name);
				jam_lset_short(buf, debug_lmod_info.names, "+", a->bits);
			}
		}
		llog(PRINTF_STREAM, logger, "bits:");
		for (long e = next_enum(&debug_names, -1);
		     e != -1; e = next_enum(&debug_names, e)) {
			LLOG_JAMBUF(PRINTF_STREAM, logger, buf) {
				jam(buf, "  ");
				jam_enum_short(buf, &debug_names, e);
				name_buf help;
				if (enum_long(&debug_help, e, &help)) {
					jam(buf, ": ");
					jam_string(buf, help.buf);
				}
			}
		}
		exit(1);
	}

	/* work through the updates */
	const struct option *option = &optarg_options[optarg_index];
	if (!ttolmod(shunk1(optarg), mods, &debug_lmod_info, debug == OPTARG_DEBUG_YES)) {
		llog(WARNING_STREAM, logger, "unrecognized --%s%s'%s' option ignored",
		     option->name,
		     (option->has_arg == optional_argument ? "=" : " "),
		     optarg);
	}
}

void optarg_debug(struct logger *logger, enum optarg_debug debug)
{
	if (optarg == NULL) {
		cur_debugging = (debug == OPTARG_DEBUG_YES ? DBG_all :
				 debug == OPTARG_DEBUG_NO ? DBG_none :
				 0);
	} else {
		lmod_t mods = {0};
		optarg_debug_lmod(logger, debug, &mods);
		cur_debugging = lmod(cur_debugging, mods);
	}
}

void optarg_version(const char *suffix)
{
	printf("Libreswan %s%s\n", libreswan_version, suffix);
	exit(0);
}
