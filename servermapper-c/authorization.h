// authorization.h -- authorization structs and functions

#ifndef AUTHORIZATION_H_GUARD
#define AUTHORIZATION_H_GUARD

#ifdef _MSC_VER
#pragma once
#endif //_MSC_VER

#define USERS_FILE "users.txt"
#define MAX_AUTH_STRING 32

typedef struct auth_user_s
{
	unsigned int m_nUserId;
	char m_rgchUsername[MAX_AUTH_STRING];
	char m_rgchPassword[MAX_AUTH_STRING];
	char m_rgchHardwareId[MAX_AUTH_STRING];
	//union
	//{
	//	boolean_t m_fIsBanned;
		char m_rgchBanReason[MAX_AUTH_STRING];
	//};
	struct auth_user_s* m_pNext;
} auth_user_t;

// sv_auth.c
_EXTERN_C_BEGIN

extern auth_user_t* g_pAuthUserHead;
extern auth_user_t* g_pAuthUserTail;

extern boolean_t AUTH_Init( void );
extern auth_user_t* AUTH_FindUser( const char* _Username );
extern void AUTH_Shutdown( void );

_EXTERN_C_END

#endif //AUTHORIZATION_H_GUARD