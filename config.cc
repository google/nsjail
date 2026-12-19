/*

   nsjail - config parsing
   -----------------------------------------

   Copyright 2017 Google Inc. All Rights Reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

#include "config.h"

#include <ctype.h>
#include <fcntl.h>
#include <google/protobuf/io/zero_copy_stream_impl.h>
#include <google/protobuf/text_format.h>
#include <google/protobuf/util/json_util.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <list>
#include <limits>
#include <string>

#include "caps.h"
#include "cmdline.h"
#include "config.pb.h"
#include "logs.h"
#include "macros.h"
#include "mnt.h"
#include "user.h"
#include "util.h"

namespace config {

uint64_t adjustRLimit(int res, const nsjail::RLimit& rl, const uint64_t val, unsigned long mul) {
	if (rl == nsjail::RLimit::VALUE) {
		if (mul != 0 && val > std::numeric_limits<uint64_t>::max() / mul) {
			LOG_F("RLIMIT %s (%d) value overflows after applying its unit multiplier",
			    util::rLimName(res).c_str(), res);
		}
		return (val * mul);
	}
	if (rl == nsjail::RLimit::SOFT) {
		return cmdline::parseRLimit(res, "soft", mul);
	}
	if (rl == nsjail::RLimit::HARD) {
		return cmdline::parseRLimit(res, "hard", mul);
	}
	if (rl == nsjail::RLimit::INF) {
		return RLIM64_INFINITY;
	}
	LOG_F("Unknown rlimit value type for rlimit:%d", res);
	abort();
}

static bool logLevelFromProto(const nsjail::LogLevel level, enum logs::llevel_t* ll) {
	switch (level) {
	case nsjail::LogLevel::DEBUG:
		*ll = logs::DEBUG;
		return true;
	case nsjail::LogLevel::INFO:
		*ll = logs::INFO;
		return true;
	case nsjail::LogLevel::WARNING:
		*ll = logs::WARNING;
		return true;
	case nsjail::LogLevel::ERROR:
		*ll = logs::ERROR;
		return true;
	case nsjail::LogLevel::FATAL:
		*ll = logs::FATAL;
		return true;
	}
	return false;
}

bool parseLogLevel(const std::string& str, enum logs::llevel_t* ll) {
	std::string name(str);
	for (char& c : name) {
		c = (char)toupper((unsigned char)c);
	}
	nsjail::LogLevel level;
	return nsjail::LogLevel_Parse(name, &level) && logLevelFromProto(level, ll);
}

static bool parseInternal(nsj_t* nsj, const nsjail::NsJailConfig& njc) {
	/*
	 * Merge the config file into the options accumulated so far instead of
	 * replacing them. Command-line options given before -C (e.g. a seccomp
	 * policy, rlimits or a time limit) must not be silently discarded just
	 * because the config file does not mention them: singular fields set in
	 * the file override earlier values, fields absent from the file keep
	 * their earlier value, and repeated fields accumulate. Options given
	 * after -C still override the file, preserving argument order.
	 */
	const int envar_base = nsj->njc.envar_size();
	/*
	 * Each rlimit value/type pair is one setting split over two fields.
	 * If the config file mentions either half, replace the pair as a unit
	 * so a type from the command line cannot silently override a value
	 * written in the file (or vice versa).
	 */
#define CLEAR_RLIMIT_PAIR(name)                          \
	do {                                             \
		if (njc.has_rlimit_##name() ||           \
		    njc.has_rlimit_##name##_type()) {    \
			nsj->njc.clear_rlimit_##name();  \
			nsj->njc.clear_rlimit_##name##_type(); \
		}                                        \
	} while (0)
	CLEAR_RLIMIT_PAIR(as);
	CLEAR_RLIMIT_PAIR(core);
	CLEAR_RLIMIT_PAIR(cpu);
	CLEAR_RLIMIT_PAIR(fsize);
	CLEAR_RLIMIT_PAIR(nofile);
	CLEAR_RLIMIT_PAIR(nproc);
	CLEAR_RLIMIT_PAIR(stack);
	CLEAR_RLIMIT_PAIR(memlock);
	CLEAR_RLIMIT_PAIR(rtprio);
	CLEAR_RLIMIT_PAIR(msgqueue);
#undef CLEAR_RLIMIT_PAIR
	nsj->njc.MergeFrom(njc);
	/*
	 * We need to copy the values from the protobuf message to the internal
	 * struct, because we need to perform some transformations on them.
	 */
	if (njc.has_log_fd()) {
		logs::logFile("", njc.log_fd());
	}
	if (njc.has_log_file()) {
		logs::logFile(njc.log_file(), STDERR_FILENO);
	}

	if (njc.has_log_level()) {
		enum logs::llevel_t ll;
		if (!logLevelFromProto(njc.log_level(), &ll)) {
			LOG_E("Unknown log_level: %d", njc.log_level());
			return false;
		}
		logs::setLogLevel(ll);
	}
	if (njc.has_log_stderr_level()) {
		enum logs::llevel_t ll;
		if (!logLevelFromProto(njc.log_stderr_level(), &ll)) {
			LOG_E("Unknown log_stderr_level: %d", njc.log_stderr_level());
			return false;
		}
		if (!logs::setLogStderrLevel(ll)) {
			return false;
		}
	}

	/*
	 * The config file's envars were appended by MergeFrom above. Expand
	 * bare names (no '=') in place from the current environment, matching
	 * cmdline::addEnv, instead of appending a second copy.
	 */
	for (int i = envar_base; i < nsj->njc.envar_size();) {
		const std::string env = nsj->njc.envar(i);
		if (env.find('=') != std::string::npos) {
			i++;
			continue;
		}
		char* e = getenv(env.c_str());
		if (!e) {
			LOG_W("Requested to use the %s envar, but it's not set. It'll be "
			      "ignored",
			    QC(env));
			nsj->njc.mutable_envar()->DeleteSubrange(i, 1);
			continue;
		}
		nsj->njc.set_envar(i, std::string(env).append("=").append(e));
		i++;
	}
	for (ssize_t i = 0; i < njc.pass_fd_size(); i++) {
		nsj->openfds.push_back(njc.pass_fd(i));
		nsj->passfds.push_back(njc.pass_fd(i));
	}
	for (ssize_t i = 0; i < njc.uidmap_size(); i++) {
		if (!user::parseId(nsj, njc.uidmap(i).inside_id(), njc.uidmap(i).outside_id(),
			njc.uidmap(i).count(), false /* is_gid */, njc.uidmap(i).use_newidmap())) {
			return false;
		}
	}
	for (ssize_t i = 0; i < njc.gidmap_size(); i++) {
		if (!user::parseId(nsj, njc.gidmap(i).inside_id(), njc.gidmap(i).outside_id(),
			njc.gidmap(i).count(), true /* is_gid */, njc.gidmap(i).use_newidmap())) {
			return false;
		}
	}

	/*
	 * Only an explicit mount_proc in the config file changes procfs
	 * handling; when the file is silent, an earlier --proc_path /
	 * --disable_proc on the command line stands.
	 */
	if (njc.has_mount_proc()) {
		if (!njc.mount_proc()) {
			nsj->proc_path.clear();
		} else if (nsj->proc_path.empty()) {
			nsj->proc_path = "/proc";
		}
		nsj->proc_path_set = true;
	} else if (!nsj->proc_path_set) {
		/* Nobody asked for procfs: keep the historical default of none */
		nsj->proc_path.clear();
	}

	if (njc.has_exec_bin()) {
		if (njc.exec_bin().has_path()) {
			nsj->argv.push_back(njc.exec_bin().path());
		}
		for (ssize_t i = 0; i < njc.exec_bin().arg().size(); i++) {
			nsj->argv.push_back(njc.exec_bin().arg(i));
		}
		if (njc.exec_bin().has_arg0() && !nsj->argv.empty()) {
			nsj->argv[0] = njc.exec_bin().arg0();
		}
		nsj->exec_fd = njc.exec_bin().exec_fd();
	}

	return true;
}

#if defined(GOOGLE_PROTOBUF_VERSION) && GOOGLE_PROTOBUF_VERSION < 4000000
#define NSJAIL_HAS_PROTOBUF_LOG_HANDLER 1
#else
#define NSJAIL_HAS_PROTOBUF_LOG_HANDLER 0
#endif

static std::list<std::string> error_messages;

#if NSJAIL_HAS_PROTOBUF_LOG_HANDLER
static void logHandler(
    google::protobuf::LogLevel level, const char* filename, int line, const std::string& message) {
	error_messages.push_back(message);
}
#endif /* NSJAIL_HAS_PROTOBUF_LOG_HANDLER */

static void flushLog() {
	for (auto message : error_messages) {
		LOG_W("ProtoTextFormat: %s", message.c_str());
	}
	error_messages.clear();
}

bool parseFile(nsj_t* nsj, const char* file) {
	LOG_D("Parsing configuration from %s", QC(file));

	std::string conf;
	if (!util::readFromFileToStr(file, &conf)) {
		LOG_E("Couldn't read config file %s", QC(file));
		return false;
	}
	if (conf.empty()) {
		LOG_E("Config file %s is empty", QC(file));
		return false;
	}

	/* Use static so we can get c_str() pointers, and copy them into the nsjconf struct */
	static nsjail::NsJailConfig json_nsc;
	static nsjail::NsJailConfig text_nsc;
	/*
	 * Both parsers merge into their message, so clear leftovers from a
	 * previous -C file; otherwise repeated fields would be merged into
	 * the accumulated config a second time.
	 */
	json_nsc.Clear();
	text_nsc.Clear();

#if NSJAIL_HAS_PROTOBUF_LOG_HANDLER
	google::protobuf::SetLogHandler(logHandler);
#endif /* NSJAIL_HAS_PROTOBUF_LOG_HANDLER */
	auto json_status = google::protobuf::util::JsonStringToMessage(conf, &json_nsc);
	bool text_parsed = google::protobuf::TextFormat::ParseFromString(conf, &text_nsc);

	if (json_status.ok() && text_parsed) {
		LOG_W("Config file %s ambiguously parsed as TextProto and ProtoJSON", QC(file));
		return false;
	}

	if (!json_status.ok() && !text_parsed) {
		LOG_E("Config file %s failed to parse as either TextProto or ProtoJSON", QC(file));
		flushLog();
		LOG_W("ProtoJSON parse status: '%s'", json_status.ToString().c_str());
		return false;
	}

	if (json_status.ok() && !text_parsed) {
		if (!json_nsc.IsInitialized()) {
			LOG_E("Config file %s is missing required fields", QC(file));
			return false;
		}
		if (!parseInternal(nsj, json_nsc)) {
			LOG_W("Couldn't parse the ProtoJSON from %s", QC(file));
			return false;
		}
		LOG_D(
		    "Parsed JSON config from %s:\n'%s'", QC(file), json_nsc.DebugString().c_str());
		return true;
	}

	if (text_parsed && !json_status.ok()) {
		if (!text_nsc.IsInitialized()) {
			LOG_E("Config file %s is missing required fields", QC(file));
			return false;
		}
		if (!parseInternal(nsj, text_nsc)) {
			LOG_W("Couldn't parse the TextProto from %s", QC(file));
			return false;
		}
		LOG_D("Parsed TextProto config from %s:\n'%s'", QC(file),
		    text_nsc.DebugString().c_str());
		return true;
	}
	return false;
}

}  // namespace config
