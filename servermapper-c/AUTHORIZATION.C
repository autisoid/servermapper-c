// sv_auth.c -- authorization handling

#include "common.h"
#include "authorization.h"

auth_user_t* g_pAuthUserHead;
auth_user_t* g_pAuthUserTail;

/*
===============
AUTH_Init

Initializes the authorization module.
Parses USERS_FILE and stores everything in a linked list
(g_pAuthUserHead and g_pAuthUserTail)
===============
*/
boolean_t AUTH_Init( void )
{
	char			rgchFormatBuffer[128]; // we're gunna snprintf here and use this later for sscanf
	char			rgchLineBuffer[256];
	char*			pszCurrentLine = NULL;
	FILE*			pfUsers = NULL;
	errno_t			nErrorCode;
	int				nNumScanned;
	auth_user_t*	pAuthUser;
	
	nErrorCode = fopen_s(&pfUsers, USERS_FILE, "rb");
	if (nErrorCode || !pfUsers)
	{
		fprintf(stderr, "%s: failure opening " USERS_FILE " for reading!\n", __func__);
		return FALSE;
	}
	memset(rgchFormatBuffer, 0, sizeof(rgchFormatBuffer));
	memset(rgchLineBuffer, 0, sizeof(rgchLineBuffer));

	AUTH_Shutdown(); // free previous entries if any to prevent memleaks

	snprintf(rgchFormatBuffer, sizeof(rgchFormatBuffer), "%%u %%%zus %%%zus %%%zus %%%zus",
		(size_t)FIELD_WIDTH(auth_user_t, m_rgchUsername),
		(size_t)FIELD_WIDTH(auth_user_t, m_rgchPassword),
		(size_t)FIELD_WIDTH(auth_user_t, m_rgchHardwareId),
		(size_t)FIELD_WIDTH(auth_user_t, m_rgchBanReason));

	while ((pszCurrentLine = fgets(rgchLineBuffer, sizeof(rgchLineBuffer), pfUsers)))
	{
		nNumScanned = 0;
		pAuthUser = (auth_user_t*)malloc(sizeof(auth_user_t));
		if (!pAuthUser)
		{
			fprintf(stderr, "%s: failure allocing %zu bytes for pAuthUser\n", __func__, sizeof(auth_user_t));
			return FALSE;
		}
		memset(pAuthUser, 0, sizeof(auth_user_t));

		if (strrchr(pszCurrentLine, '\r'))
		{
			pszCurrentLine[strcspn(pszCurrentLine, "\r")] = '\0'; // fgets memes
		}
		if (strrchr(pszCurrentLine, '\n'))
		{
			pszCurrentLine[strcspn(pszCurrentLine, "\n")] = '\0';
		}
#if 0
		nNumScanned = sscanf_s(pszCurrentLine, "%u %s %s %s %s", &pAuthUser->m_nUserId,
			pAuthUser->m_rgchUsername,		_MSC_SPEC(Q_ARRAYSIZE(pAuthUser->m_rgchUsername)),
			pAuthUser->m_rgchPassword,		_MSC_SPEC(Q_ARRAYSIZE(pAuthUser->m_rgchPassword)),
			pAuthUser->m_rgchHardwareId,	_MSC_SPEC(Q_ARRAYSIZE(pAuthUser->m_rgchHardwareId)),
			pAuthUser->m_rgchBanReason,		_MSC_SPEC(Q_ARRAYSIZE(pAuthUser->m_rgchBanReason)));
#else
		nNumScanned = sscanf(pszCurrentLine, rgchFormatBuffer, &pAuthUser->m_nUserId,
			pAuthUser->m_rgchUsername,
			pAuthUser->m_rgchPassword,
			pAuthUser->m_rgchHardwareId,
			pAuthUser->m_rgchBanReason);
#endif
		if (nNumScanned == 5)
		{
			;
			// the entry contains a ban reason, m_fIsBanned is TRUE
			//fprintf(stdout, "%s: %s is banned\n", __func__, pAuthUser->m_rgchUsername);
 		}
		else if (nNumScanned == 4)
		{
			;
		}
		else
		{
			fprintf(stderr, "%s: nNumScanned (%d) isn't 4 nor 5 (line is \"%s\")\n", __func__, nNumScanned, pszCurrentLine);
			free(pAuthUser);
			continue;
		}

		if (!g_pAuthUserHead)
		{
			g_pAuthUserHead = g_pAuthUserTail = pAuthUser;
		}
		else
		{
			g_pAuthUserTail->m_pNext = pAuthUser;
			g_pAuthUserTail = pAuthUser;
		}
	}

	fclose(pfUsers);

	return TRUE;
}

/*
===============
AUTH_FindUser

Finds the user with _Username
Returns NULL if the specified user doesn't exist
===============
*/
auth_user_t* AUTH_FindUser( const char* _Username )
{
	auth_user_t* pCurrent = g_pAuthUserHead;

	while (pCurrent)
	{
		if (!strcmp(pCurrent->m_rgchUsername, _Username))
		{
			return pCurrent;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return NULL;
}

/*
===============
AUTH_Shutdown

Frees the auth user linked list
===============
*/
void AUTH_Shutdown( void )
{
	auth_user_t* pCurrent = g_pAuthUserHead;
	auth_user_t* pNext = NULL;

	while (pCurrent)
	{
		pNext = pCurrent->m_pNext;

		free(pCurrent);

		pCurrent = pNext;
	}

	g_pAuthUserHead = g_pAuthUserTail = NULL;
}