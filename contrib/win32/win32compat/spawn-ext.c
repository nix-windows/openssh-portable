#include <Windows.h>
#include <stdlib.h>
#include "misc_internal.h"
#include "signal_internal.h"
#include "inc\unistd.h"
#include "debug.h"

int posix_spawn_internal(pid_t *pidp, const char *path, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[], HANDLE user_token, BOOLEAN prepend_module_path, BOOLEAN load_user_env);


/* EXPERIMENT (X_LINKTEST): can the monitor link a filtered token to a full one? */
static void
link_test(HANDLE full, const char *user)
{
	HANDLE proc = NULL, filtered = NULL, second = NULL;
	TOKEN_PRIVILEGES *privs = NULL;
	DWORD len = 0, i;
	TOKEN_LINKED_TOKEN link = { 0 };
	TOKEN_ELEVATION_TYPE et = 0;
	const char *names[] = { "SeCreateTokenPrivilege", "SeTcbPrivilege" };

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &proc))
		return;
	GetTokenInformation(proc, TokenPrivileges, NULL, 0, &len);
	if ((privs = malloc(len)) && GetTokenInformation(proc, TokenPrivileges, privs, len, &len))
		for (i = 0; i < privs->PrivilegeCount; i++) {
			char name[64]; DWORD n = sizeof(name);
			LookupPrivilegeNameA(NULL, &privs->Privileges[i].Luid, name, &n);
			debug("link_test: monitor has %s (attrs 0x%x)", name, privs->Privileges[i].Attributes);
		}
	for (i = 0; i < 2; i++) {
		TOKEN_PRIVILEGES tp = { 1 };
		LookupPrivilegeValueA(NULL, names[i], &tp.Privileges[0].Luid);
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
		AdjustTokenPrivileges(proc, FALSE, &tp, sizeof(tp), NULL, NULL);
		debug("link_test: enabling %s: %d", names[i], GetLastError());
	}
	filtered = filter_administrator_token(full, 0);
	link.LinkedToken = full;
	if (filtered && !SetTokenInformation(filtered, TokenLinkedToken, &link, sizeof(link)))
		debug("link_test: same-session link failed with %d", GetLastError());
	else if (filtered)
		debug("link_test: same-session link OK");
	if (filtered && (second = get_user_token(user, 1)) != NULL) {
		link.LinkedToken = second;
		if (!SetTokenInformation(filtered, TokenLinkedToken, &link, sizeof(link)))
			debug("link_test: second-session link failed with %d", GetLastError());
		else
			debug("link_test: second-session link OK");
	}
	if (filtered) {
		GetTokenInformation(filtered, TokenElevationType, &et, sizeof(et), &len);
		debug("link_test: filtered elevation type %d", (int)et);
		if (GetTokenInformation(filtered, TokenLinkedToken, &link, sizeof(link), &len)) {
			debug("link_test: filtered token reports a linked token");
			CloseHandle(link.LinkedToken);
		}
		CloseHandle(filtered);
	}
	if (second)
		CloseHandle(second);
	free(privs);
	CloseHandle(proc);
}
int
__posix_spawn_asuser(pid_t *pidp, const char *path, const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp, char *const argv[], char *const envp[], char* user)
{
	extern HANDLE password_auth_token;
	extern HANDLE sspi_auth_user;

	int r = -1;
	/* use token generated from password auth if already present */
	HANDLE user_token = NULL;
	HANDLE profile = NULL;
	HANDLE profile_token = NULL;
	pid_t pid = 0;
	BOOLEAN token_from_sspi = FALSE;
	BOOLEAN token_from_password_auth = FALSE;

	if (password_auth_token) {
		user_token = password_auth_token;
		token_from_password_auth = TRUE;
	}
	else if (sspi_auth_user) {
		user_token = sspi_auth_user;
		token_from_sspi = TRUE;
	}

	if (!user_token) {
		if ((user_token = get_user_token(user, 1)) == NULL) {
			error("unable to get security token for user %s", user);
			errno = EOTHER;
			return -1;
		}
	}
	/*
	 * This identity check decides whether to load both the user's profile and
	 * environment block.
	 */
	BOOLEAN is_privsep = (strcmp(user, "sshd") == 0);
	if (!is_privsep && getenv("X_LINKTEST"))
		link_test(user_token, user);
	if (!is_privsep) {
		profile = load_user_profile(user_token, user);
		if (profile != NULL) {
			/* least-privilege token copy kept for unload at child exit */
			if (!DuplicateHandle(GetCurrentProcess(), user_token, GetCurrentProcess(),
			    &profile_token, TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, FALSE, 0)) {
				debug3("%s: DuplicateHandle() failed with error %d.", __FUNCTION__, GetLastError());
				profile_token = NULL;
			}
		}
	}

	r = posix_spawn_internal(&pid, path, file_actions, attrp, argv, envp, user_token, TRUE, !is_privsep);

	if (pidp && r == 0)
		*pidp = pid;

	if (profile != NULL) {
		BOOLEAN child_has_profile = FALSE;
		if (r == 0 && profile_token != NULL)
			child_has_profile = (register_child_profile(pid, profile, profile_token) == 0);

		if (!child_has_profile) {
			unload_user_profile(profile_token ? profile_token : user_token, profile);
			if (profile_token)
				CloseHandle(profile_token);
		}
	}

	/* token ownership: SSPI token is freed by the GSS credential, not here */
	if (!token_from_sspi) {
		CloseHandle(user_token);
		if (token_from_password_auth)
			password_auth_token = NULL;
	}
	return r;
}
