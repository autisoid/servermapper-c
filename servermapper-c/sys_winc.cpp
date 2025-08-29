// sys_winc.cpp -- C++ version of sys_win.c

#ifdef _WIN32

#include "common.h"
#include "sys.h"
#include "timer.h"

CTimer* g_pTimer;

_EXTERN_C_BEGIN

/*
===============
Sys_Init
===============
*/
void Sys_Init( void )
{
	g_pTimer = new CTimer();
	g_pTimer->Initialise();
}

/*
===============
Sys_Frame
===============
*/
void Sys_Frame( void )
{
	g_pTimer->Process();
}

/*
===============
Sys_Shutdown
===============
*/
void Sys_Shutdown( void )
{
	delete g_pTimer;
}

/*
===============
Sys_GetCurrentTimeInMillis
===============
*/
unsigned int Sys_GetCurrentTimeInMillis( void )
{
	return (unsigned int)(g_pTimer->m_nTimeInMilliseconds & 0x7FFFFFFF);
}

_EXTERN_C_END

#endif //_WIN32