#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

namespace {

int run_file(const std::string& path, size_t* count) {
	FILE* f = fopen(path.c_str(), "rb");
	if (f == nullptr) {
		fprintf(stderr, "Failed to open %s: %s\n", path.c_str(), strerror(errno));
		return 1;
	}
	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return 1;
	}
	long sz = ftell(f);
	if (sz < 0) {
		fclose(f);
		return 1;
	}
	rewind(f);

	std::vector<uint8_t> buf(static_cast<size_t>(sz));
	if (sz > 0 && fread(buf.data(), 1, buf.size(), f) != buf.size()) {
		fclose(f);
		return 1;
	}
	fclose(f);

	LLVMFuzzerTestOneInput(buf.data(), buf.size());
	++(*count);
	return 0;
}

int run_path(const std::string& path, size_t* count) {
	struct stat st = {};
	if (stat(path.c_str(), &st) != 0) {
		fprintf(stderr, "stat(%s) failed: %s\n", path.c_str(), strerror(errno));
		return 1;
	}
	if (S_ISDIR(st.st_mode)) {
		DIR* dir = opendir(path.c_str());
		if (dir == nullptr) {
			fprintf(stderr, "opendir(%s) failed: %s\n", path.c_str(), strerror(errno));
			return 1;
		}
		int rc = 0;
		while (struct dirent* ent = readdir(dir)) {
			if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
				continue;
			}
			std::string child = path + "/" + ent->d_name;
			if (run_path(child, count) != 0) {
				rc = 1;
				break;
			}
		}
		closedir(dir);
		return rc;
	}
	return run_file(path, count);
}

}  // namespace

int main(int argc, char** argv) {
	size_t count = 0;
	if (argc < 2) {
		/* Always exercise empty and minimal inputs even with no args. */
		const uint8_t empty = 0;
		LLVMFuzzerTestOneInput(&empty, 0);
		LLVMFuzzerTestOneInput(&empty, 1);
		printf("PASS: standalone fuzz driver executed 2 minimal inputs\n");
		return 0;
	}
	for (int i = 1; i < argc; ++i) {
		if (run_path(argv[i], &count) != 0) {
			return 1;
		}
	}
	printf("PASS: standalone fuzz driver executed %zu inputs\n", count);
	return 0;
}
