#include <google/protobuf/text_format.h>
#include <stdlib.h>
#include <unistd.h>

#include <fstream>
#include <iterator>
#include <string>

#include "logs.h"
#include "nsjail.h"
#include "unotify/stats.h"

static unotify::SyscallRecord pathRecord(const std::string& path, const std::string& arg) {
	unotify::SyscallRecord rec;
	rec.name = "openat";
	rec.args.push_back(arg);
	rec.res.has_path1 = true;
	rec.res.path1.path = path;
	return rec;
}

int main() {
	/* printStats() logs the whole report at INFO level. */
	logs::setLogLevel(logs::ERROR);

	char dir[] = "/tmp/unotify_stats_test.XXXXXX";
	if (mkdtemp(dir) == nullptr) return 1;
	const std::string report_path = std::string(dir) + "/report";

	constexpr int kSmall = 100;
	/* 1 MiB each, more than the 64 MiB limit in total. */
	constexpr int kLarge = 80;
	for (int i = 0; i < kSmall; i++) {
		unotify::addStat(pathRecord("/small/" + std::to_string(i), "flags=O_RDONLY"));
	}
	const std::string large_arg(1024 * 1024, 'x');
	for (int i = 0; i < kLarge; i++) {
		unotify::addStat(pathRecord("/large/" + std::to_string(i), large_arg));
	}
	/* A record that is already kept is still counted after the limit is reached. */
	unotify::addStat(pathRecord("/small/0", "flags=O_RDONLY"));

	nsj_t nsj{};
	nsj.njc.set_seccomp_unotify(true);
	nsj.njc.set_seccomp_unotify_report(report_path);
	unotify::printStats(&nsj);

	std::ifstream in(report_path);
	std::string text;
	text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
	unlink(report_path.c_str());
	rmdir(dir);

	unotify::Stat report;
	if (!google::protobuf::TextFormat::ParseFromString(text, &report)) return 2;

	/* printStats() repeats every kept record (re-keyed aggregation, protobuf copy, and text
	 * escaping), so the serialized report is bounded separately from the retained records.
	 * Without that bound this string holds every retained 1 MiB argument. */
	if (text.size() > 8 * 1024 * 1024) return 7;

	int small = 0, large = 0;
	uint64_t first_count = 0;
	for (const auto& path : report.fs_access()) {
		if (path.path().rfind("/small/", 0) == 0) small++;
		if (path.path().rfind("/large/", 0) == 0) large++;
		if (path.path() == "/small/0") first_count = path.count();
	}
	if (small != kSmall) return 3;
	if (first_count != 2) return 4;
	if (large == 0 || large >= kLarge) return 5;
	if (report.omitted_records() != (uint64_t)(kLarge - large)) return 6;
	return 0;
}
