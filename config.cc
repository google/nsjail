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
#include <google/protobuf/io/tokenizer.h>
#include <google/protobuf/io/zero_copy_stream_impl.h>
#include <google/protobuf/text_format.h>
#include <google/protobuf/util/json_util.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <limits>
#include <list>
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
	nsj->njc.CopyFrom(njc);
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

	for (ssize_t i = 0; i < njc.envar_size(); i++) {
		cmdline::addEnv(nsj, njc.envar(i));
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

	if (!njc.mount_proc()) {
		nsj->proc_path.clear();
	}
	if (njc.has_seccomp_policy_file()) {
		nsj->njc.set_seccomp_policy_file(njc.seccomp_policy_file());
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

#if !NSJAIL_HAS_PROTOBUF_LOG_HANDLER
class IgnoreTextProtoErrors final : public google::protobuf::io::ErrorCollector {
       public:
	void RecordError(int, int, absl::string_view) override {
	}
};
#endif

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

#if NSJAIL_HAS_PROTOBUF_LOG_HANDLER
	google::protobuf::SetLogHandler(logHandler);
#endif /* NSJAIL_HAS_PROTOBUF_LOG_HANDLER */
	auto json_status = google::protobuf::util::JsonStringToMessage(conf, &json_nsc);
#if NSJAIL_HAS_PROTOBUF_LOG_HANDLER
	bool text_parsed = google::protobuf::TextFormat::ParseFromString(conf, &text_nsc);
#else
	IgnoreTextProtoErrors ignored_errors;
	google::protobuf::TextFormat::Parser parser;
	if (json_status.ok()) {
		parser.RecordErrorsTo(&ignored_errors);
	}
	bool text_parsed = parser.ParseFromString(conf, &text_nsc);
#endif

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
