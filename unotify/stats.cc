#include "unotify/stats.h"

#include <errno.h>
#include <fcntl.h>
#include <google/protobuf/text_format.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <map>
#include <mutex>
#include <vector>

#include "logs.h"
#include "util.h"

namespace unotify {

static std::mutex stats_mu;
/* Aggregates syscall statistics on the fly.
 * Uses std::map which requires SyscallRecord to have operator<. */
static std::map<SyscallRecord, size_t> stats;

/* Distinct records are kept until the report is written, and their keys (paths, argv, envp)
 * come from the sandboxee. The supervisor is not covered by the jail's rlimits or cgroup, so
 * bound the memory they take. Records that are already kept continue to be counted. */
static constexpr size_t kMaxStatsBytes = 64 * 1024 * 1024;

/* The report built in printStats() repeats every kept record: it is re-keyed into the
 * aggregation maps, copied into the protobuf messages and serialized as text, which escapes
 * non-printable bytes with up to four characters each. All of that comes from the sandboxee
 * as well, so charge it against a budget of its own; otherwise the retained-record budget
 * above can still turn into a much larger peak while the report is assembled. */
static constexpr size_t kMaxReportBytes = 8 * 1024 * 1024;
static size_t stats_bytes = 0;
static uint64_t stats_omitted = 0;

/* Reports can contain traced argv and environment data. Write privately and replace the
 * destination instead of following it. */
static bool writeReportAtomically(const std::string& path, const std::string& report) {
	std::string tmp_template = path + ".tmp.XXXXXX";
	std::vector<char> tmp_path(tmp_template.begin(), tmp_template.end());
	tmp_path.push_back('\0');

	int fd = mkostemp(tmp_path.data(), O_CLOEXEC);
	if (fd == -1) {
		return false;
	}

	if (!util::writeToFd(fd, report.data(), report.size())) {
		int saved_errno = errno != 0 ? errno : EIO;
		close(fd);
		unlink(tmp_path.data());
		errno = saved_errno;
		return false;
	}
	if (close(fd) == -1) {
		int saved_errno = errno;
		unlink(tmp_path.data());
		errno = saved_errno;
		return false;
	}

	if (rename(tmp_path.data(), path.c_str()) == -1) {
		int saved_errno = errno;
		unlink(tmp_path.data());
		errno = saved_errno;
		return false;
	}
	return true;
}

static size_t pathInfoSize(const PathInfoRecord& rec) {
	return rec.path.size() + rec.mode_extra.size();
}

static size_t recordSize(const SyscallRecord& rec) {
	size_t size = sizeof(rec) + rec.name.size() + pathInfoSize(rec.res.path1) +
		      pathInfoSize(rec.res.path2) + pathInfoSize(rec.res.net_path) +
		      rec.res.net_endpoint.size();
	for (const auto& arg : rec.args) {
		size += sizeof(arg) + arg.size();
	}
	return size;
}

void addStat(const SyscallRecord& rec) {
	std::lock_guard<std::mutex> lock(stats_mu);
	auto it = stats.lower_bound(rec);
	if (it != stats.end() && !(rec < it->first)) {
		it->second++;
		return;
	}
	size_t size = recordSize(rec);
	if (size > kMaxStatsBytes - stats_bytes) {
		if (stats_omitted++ == 0) {
			LOG_W("unotify statistics are limited to %zu bytes, distinct syscalls that "
			      "no longer fit are not recorded",
			    kMaxStatsBytes);
		}
		return;
	}
	stats_bytes += size;
	stats.emplace_hint(it, rec, 1);
}

static void fillPathInfoPb(Stat_Path* pb, const PathInfoRecord& rec) {
	pb->set_path(rec.path);
	pb->set_jail_type(rec.jail_type);
	pb->set_main_type(rec.main_type);
	pb->set_exists_in_jail(
	    rec.jail_type != Stat_Path_Type_NONEXISTENT && rec.jail_type != Stat_Path_Type_UNKNOWN);
	pb->set_exists_in_main(
	    rec.main_type != Stat_Path_Type_NONEXISTENT && rec.main_type != Stat_Path_Type_UNKNOWN);
	if (rec.mode != Stat_Path_Mode_UNSPECIFIED) {
		pb->set_mode(rec.mode);
	}
}

struct NetInfoRecord {
	Stat_NetResource_Type type = Stat_NetResource_Type_UNKNOWN;
	std::string endpoint;
	bool has_port = false;
	uint32_t port = 0;
	bool has_path = false;
	PathInfoRecord path;

	bool operator<(const NetInfoRecord& o) const {
		if (type != o.type) return type < o.type;
		if (endpoint != o.endpoint) return endpoint < o.endpoint;
		if (has_port != o.has_port) return has_port < o.has_port;
		if (has_port) {
			if (port != o.port) return port < o.port;
		}
		if (has_path != o.has_path) return has_path < o.has_path;
		if (has_path) {
			if (path < o.path) return true;
			if (o.path < path) return false;
		}
		return false;
	}
};

struct SyscallKey {
	std::string name;
	std::vector<std::string> args;
	bool operator<(const SyscallKey& o) const {
		if (name != o.name) return name < o.name;
		return args < o.args;
	}
};

struct FsStats {
	uint64_t count = 0;
	std::map<SyscallKey, uint64_t> syscalls;
};

struct NetStats {
	uint64_t count = 0;
	std::map<SyscallKey, uint64_t> syscalls;
};

void printStats(nsj_t* nsj) {
	if (!nsj->njc.seccomp_unotify()) {
		return;
	}
	if (stats.empty()) {
		return;	 // Do not emit if empty
	}

	std::map<PathInfoRecord, FsStats> fs_stats;
	std::map<NetInfoRecord, NetStats> net_stats;
	uint64_t omitted = 0;
	uint64_t report_omitted = 0;

	{
		std::lock_guard<std::mutex> lock(stats_mu);
		omitted = stats_omitted;
		size_t report_bytes = 0;
		for (const auto& [rec, count] : stats) {
			/* Upper bound of what this record adds to the serialized report. */
			size_t report_cost = 4 * recordSize(rec) + 128;
			if (report_cost > kMaxReportBytes - report_bytes) {
				report_omitted += count;
				continue;
			}
			report_bytes += report_cost;

			SyscallKey sys_key{rec.name, rec.args};

			if (rec.res.has_path1) {
				SyscallKey p1_key = sys_key;
				if (!rec.res.path1.mode_extra.empty()) {
					p1_key.args.push_back(
					    "mode_extra=" + rec.res.path1.mode_extra);
				}
				fs_stats[rec.res.path1].count += count;
				fs_stats[rec.res.path1].syscalls[p1_key] += count;
			}
			if (rec.res.has_path2) {
				SyscallKey p2_key = sys_key;
				if (!rec.res.path2.mode_extra.empty()) {
					p2_key.args.push_back(
					    "mode_extra=" + rec.res.path2.mode_extra);
				}
				fs_stats[rec.res.path2].count += count;
				fs_stats[rec.res.path2].syscalls[p2_key] += count;
			}
			if (rec.res.has_net) {
				NetInfoRecord net_rec;
				net_rec.type = rec.res.net_type;
				net_rec.endpoint = rec.res.net_endpoint;
				net_rec.has_port = rec.res.has_net_port;
				net_rec.port = rec.res.net_port;
				net_rec.has_path = rec.res.has_net_path;
				net_rec.path = rec.res.net_path;

				net_stats[net_rec].count += count;
				net_stats[net_rec].syscalls[sys_key] += count;
			}
		}
		omitted += report_omitted;
	}

	if (report_omitted > 0) {
		LOG_W("unotify report is limited to %zu bytes, %llu syscall entries that no "
			   "longer fit were omitted",
			kMaxReportBytes, (unsigned long long)report_omitted);
	}

	Stat report_pb;
	if (omitted > 0) {
		report_pb.set_omitted_records(omitted);
	}

	for (const auto& [path_rec, fs_stat] : fs_stats) {
		Stat_Path* fs_pb = report_pb.add_fs_access();
		fs_pb->set_count(fs_stat.count);
		fillPathInfoPb(fs_pb, path_rec);

		for (const auto& [sys_key, sys_count] : fs_stat.syscalls) {
			Stat_Syscall* sys_pb = fs_pb->add_syscall();
			sys_pb->set_name(sys_key.name);
			sys_pb->set_count(sys_count);
			for (const auto& arg : sys_key.args) {
				sys_pb->add_args(arg);
			}
		}
	}

	for (const auto& [net_rec, net_stat] : net_stats) {
		Stat_NetResource* net_pb = report_pb.add_net_access();
		net_pb->set_count(net_stat.count);

		net_pb->set_type(net_rec.type);
		if (!net_rec.endpoint.empty()) {
			net_pb->set_endpoint(net_rec.endpoint);
		}
		if (net_rec.has_port) {
			net_pb->set_port(net_rec.port);
		}
		if (net_rec.has_path) {
			fillPathInfoPb(net_pb->mutable_socket_path(), net_rec.path);
		}

		for (const auto& [sys_key, sys_count] : net_stat.syscalls) {
			Stat_Syscall* sys_pb = net_pb->add_syscall();
			sys_pb->set_name(sys_key.name);
			sys_pb->set_count(sys_count);
			for (const auto& arg : sys_key.args) {
				sys_pb->add_args(arg);
			}
		}
	}

	std::string text_report;
	if (!google::protobuf::TextFormat::PrintToString(report_pb, &text_report)) {
		LOG_W("Failed to format unotify report");
		return;
	}

	LOG_I("unotify report:\n%s", text_report.c_str());

	if (!nsj->njc.seccomp_unotify_report().empty()) {
		if (!writeReportAtomically(nsj->njc.seccomp_unotify_report(), text_report)) {
			PLOG_W("Failed to write unotify report to %s",
			    nsj->njc.seccomp_unotify_report().c_str());
		}
	}
}

}  // namespace unotify
