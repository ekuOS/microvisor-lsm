// SPDX-License-Identifier: GPL-2.0-only
/* PID 1 and the marked and unmarked native executables on the CI ext4 disk. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { perror(#expr); exit(1); } } while (0)

static void run_child(int gid, const char *exe)
{
	pid_t pid = fork();
	int status;

	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(setgid(gid) == 0 && setuid(1000) == 0);
		if (exe) {
			execl(exe, exe, NULL);
			perror(exe);
			_exit(1);
		}
		CHECK(open("/ordinary", O_RDONLY) >= 0);
		CHECK(open("/data", O_RDONLY) == -1 && errno == EACCES);
		CHECK(open("/malformed", O_RDONLY) == -1 && errno == EACCES);
		_exit(0);
	}
	CHECK(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "%s (gid %d): wait status %#x\n", exe ? exe : "plain", gid, status);
		exit(1);
	}
}

int main(int argc, char **argv)
{
	if (!strcmp(argv[0], "/app")) {
		char byte;

		CHECK(getegid() == 1000 && getgid() == 1000);
		int data = open("/data", O_RDONLY);
		int ordinary = open("/ordinary", O_RDONLY);
		CHECK(data >= 0 && ordinary >= 0);
		CHECK(read(data, &byte, 1) == 0);
		int created = open("/profile/cookies", O_CREAT | O_RDWR, 0600);
		char label[16];
		CHECK(created >= 0);
		CHECK(fgetxattr(created, "security.microvisor", label, sizeof(label)) == 6);
		CHECK(!memcmp(label, "data:1", 6));
		CHECK(link("/profile/cookies", "/scratch/alias") == 0);
		CHECK(write(created, "cookie", 6) == 6);
		CHECK(rename("/scratch/incoming", "/profile/import") == -1 && errno == EACCES);
		CHECK(ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1 && errno == EACCES);
		CHECK(dup2(data, 20) == 20 && dup2(ordinary, 21) == 21);
		execl("/helper", "/helper", NULL);
		perror("/helper");
		return 1;
	}
	if (!strcmp(argv[0], "/helper")) {
		char byte;

		CHECK(read(20, &byte, 1) == -1 && errno == EACCES);
		CHECK(read(21, &byte, 1) == -1 && errno == EACCES);
		CHECK(open("/profile/cookies", O_RDONLY) == -1 && errno == EACCES);
		CHECK(open("/scratch/alias", O_RDONLY) == -1 && errno == EACCES);
		return 0;
	}
	if (!strcmp(argv[0], "/other")) {
		CHECK(open("/other-data", O_RDONLY) >= 0);
		CHECK(open("/data", O_RDONLY) == -1 && errno == EACCES);
		return 0;
	}

	CHECK(getpid() == 1);
	CHECK(setxattr("/app", "security.microvisor", "exec:2", 6, 0) == -1 && errno == EPERM);
	CHECK(removexattr("/app", "security.microvisor") == -1 && errno == EPERM);
	run_child(1000, NULL);
	run_child(61000, NULL);
	run_child(1000, "/other");
	run_child(1000, "/app");
	puts("microvisor: runtime checks passed");
	fflush(stdout);
	reboot(RB_POWER_OFF);
	return 1;
}
