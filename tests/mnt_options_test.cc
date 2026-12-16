#include "mnt_options.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>

#include <string>

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static void testExtractGenericMountOptions() {
	/* Default -B starts writable (flags = MS_BIND | MS_REC | MS_PRIVATE). */
	uintptr_t flags = MS_BIND | MS_REC | MS_PRIVATE;
	std::string fs_opts = mnt::extractGenericMountOptions("ro,noexec,nosuid,nodev", &flags);
	CHECK(fs_opts.empty());
	CHECK((flags & (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV)) ==
	      (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV));

	/* Filesystem-specific options survive while generic flags are extracted. */
	flags = 0;
	fs_opts =
	    mnt::extractGenericMountOptions("size=4194304,noexec,nosuid,mode=0755,ro", &flags);
	CHECK(fs_opts == "size=4194304,mode=0755");
	CHECK(flags == (MS_NOEXEC | MS_NOSUID | MS_RDONLY));

	/* Later options override earlier flags cleanly (rw/exec/suid/dev). */
	flags = MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV;
	fs_opts = mnt::extractGenericMountOptions("rw,exec,suid,dev", &flags);
	CHECK(fs_opts.empty());
	CHECK(flags == 0);

	/* Empty tokens and unknown fs options are handled without corruption. */
	flags = 0;
	fs_opts = mnt::extractGenericMountOptions(",ro,,nr_inodes=1024,nodev,", &flags);
	CHECK(fs_opts == "nr_inodes=1024");
	CHECK(flags == (MS_RDONLY | MS_NODEV));
}

static void testApplyMountOptionsBind() {
	std::string fs_opts;
	std::string err;

	/* Empty option string is a valid no-op on bind mounts. */
	uintptr_t flags = MS_BIND | MS_REC | MS_PRIVATE | MS_RDONLY;
	CHECK(mnt::applyMountOptions("", /*is_bind=*/true, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK(err.empty());
	CHECK(flags == (MS_BIND | MS_REC | MS_PRIVATE | MS_RDONLY));

	/* Tightening a writable bind mount with generic options succeeds. */
	flags = MS_BIND | MS_REC | MS_PRIVATE;
	CHECK(mnt::applyMountOptions(
	    "ro,noexec,nosuid,nodev", /*is_bind=*/true, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK((flags & (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV)) ==
	      (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV));

	/* Tightening a read-only bind mount with additional restrictions succeeds. */
	flags = MS_BIND | MS_REC | MS_PRIVATE | MS_RDONLY;
	CHECK(mnt::applyMountOptions(
	    "noexec,nosuid,nodev", /*is_bind=*/true, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK((flags & (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV)) ==
	      (MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV));

	/* Writable bind mount allows explicit rw / ro,rw. */
	flags = MS_BIND | MS_REC | MS_PRIVATE;
	CHECK(mnt::applyMountOptions("ro,rw", /*is_bind=*/true, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK((flags & MS_RDONLY) == 0);

	/* Bind mounts reject unknown options and leave flags unchanged. */
	const char* const bad_bind_opts[] = {
	    "noexc",
	    "nosymfollow",
	    "size=4194304",
	    " noexec",
	    "noexec ",
	    "ro,noexc",
	    ",",
	    ",noexec",
	    "noexec,",
	    "noexec,,nosuid",
	};
	for (const char* opt : bad_bind_opts) {
		flags = MS_BIND | MS_REC | MS_PRIVATE;
		err.clear();
		CHECK(!mnt::applyMountOptions(opt, /*is_bind=*/true, &flags, &fs_opts, &err));
		CHECK(!err.empty());
		CHECK(flags == (MS_BIND | MS_REC | MS_PRIVATE));
	}

	/* Bind mounts cannot relax required restrictive flags. */
	struct {
		uintptr_t initial;
		const char* options;
	} const relax_cases[] = {
	    {MS_BIND | MS_RDONLY, "rw"},
	    {MS_BIND | MS_RDONLY, "noexec,rw"},
	    {MS_BIND | MS_RDONLY, "ro,rw"},
	    {MS_BIND | MS_NOEXEC, "exec"},
	    {MS_BIND | MS_NOSUID, "suid"},
	    {MS_BIND | MS_NODEV, "dev"},
	    {MS_BIND | MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV, "rw,exec,suid,dev"},
	};
	for (const auto& tc : relax_cases) {
		flags = tc.initial;
		err.clear();
		CHECK(
		    !mnt::applyMountOptions(tc.options, /*is_bind=*/true, &flags, &fs_opts, &err));
		CHECK(!err.empty());
		CHECK(flags == tc.initial);
	}
}

static void testApplyMountOptionsNonBind() {
	std::string fs_opts;
	std::string err;

	/* Filesystem-specific options pass through while generic flags apply. */
	uintptr_t flags = 0;
	CHECK(mnt::applyMountOptions("size=4194304,noexec,nosuid,mode=0755,ro",
	    /*is_bind=*/false, &flags, &fs_opts, &err));
	CHECK(fs_opts == "size=4194304,mode=0755");
	CHECK(flags == (MS_NOEXEC | MS_NOSUID | MS_RDONLY));

	/* Writable tmpfs accepts explicit rw or tightening to ro. */
	flags = 0;
	CHECK(mnt::applyMountOptions("rw", /*is_bind=*/false, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK(flags == 0);

	flags = 0;
	CHECK(mnt::applyMountOptions("ro", /*is_bind=*/false, &flags, &fs_opts, &err));
	CHECK(fs_opts.empty());
	CHECK(flags == MS_RDONLY);

	/* Non-bind mounts still cannot clear required restrictive flags. */
	struct {
		uintptr_t initial;
		const char* options;
	} const nonbind_relax[] = {
	    {MS_RDONLY, "size=4194304,rw"},
	    {MS_NOEXEC, "size=4194304,exec"},
	    {MS_NOSUID, "suid"},
	    {MS_NODEV, "dev"},
	};
	for (const auto& tc : nonbind_relax) {
		flags = tc.initial;
		fs_opts = "unchanged";
		err.clear();
		CHECK(
		    !mnt::applyMountOptions(tc.options, /*is_bind=*/false, &flags, &fs_opts, &err));
		CHECK(!err.empty());
		CHECK(flags == tc.initial);
		CHECK(fs_opts == "unchanged");
	}

	/* Null flags pointer fails closed cleanly. */
	err.clear();
	CHECK(!mnt::applyMountOptions("ro", /*is_bind=*/false, nullptr, &fs_opts, &err));
	CHECK(!err.empty());
}

static void testMountAttrSetFromFlags() {
	uint64_t attr_set = 0;
	std::string err;

	/* Every per mount restriction maps to its mount_setattr() bit. */
	CHECK(mnt::mountAttrSetFromFlags(
	    MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, &attr_set, &err));
	CHECK(attr_set ==
	      (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC));
	CHECK(err.empty());

	/* No restriction, no bits. */
	attr_set = 0xdeadbeef;
	CHECK(mnt::mountAttrSetFromFlags(0, &attr_set, &err));
	CHECK(attr_set == 0);

	/* MS_NOSYMFOLLOW is either mapped or refused, never dropped. */
	attr_set = 0xdeadbeef;
	err.clear();
	bool ok = mnt::mountAttrSetFromFlags(MS_NOSYMFOLLOW, &attr_set, &err);
#if defined(MOUNT_ATTR_NOSYMFOLLOW)
	CHECK(ok);
	CHECK(attr_set == MOUNT_ATTR_NOSYMFOLLOW);
	CHECK(err.empty());
#else
	/* This build cannot express the flag, so it must fail closed and leave
	 * the output untouched. */
	CHECK(!ok);
	CHECK(attr_set == 0xdeadbeef);
	CHECK(!err.empty());
#endif

	/* Combined with other restrictions the same fail closed rule applies. */
	attr_set = 0xdeadbeef;
	err.clear();
	ok = mnt::mountAttrSetFromFlags(MS_RDONLY | MS_NOSYMFOLLOW, &attr_set, &err);
#if defined(MOUNT_ATTR_NOSYMFOLLOW)
	CHECK(ok);
	CHECK(attr_set == (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSYMFOLLOW));
#else
	CHECK(!ok);
	CHECK(attr_set == 0xdeadbeef);
	CHECK(!err.empty());
#endif

	/* Null output pointer fails closed with a message. */
	CHECK(!mnt::mountAttrSetFromFlags(MS_RDONLY, nullptr, &err));
	CHECK(!err.empty());
}

int main() {
	testExtractGenericMountOptions();
	testApplyMountOptionsBind();
	testApplyMountOptionsNonBind();
	testMountAttrSetFromFlags();
	puts("mnt_options_test: passed");
	return 0;
}
