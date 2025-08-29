// sys_win.c -- Windows-specific implementations of Sys_ functions

#ifdef _WIN32

#include "common.h"
#include "sys.h"

/*
===============
Sys_Sleep
===============
*/
void Sys_Sleep( unsigned int _Msec )
{
	Sleep(_Msec);
}

/*
===============
Sys_CloseSocket
===============
*/
int Sys_CloseSocket( socket_t _Socket )
{
	return NET_WSCloseSocket(_Socket);
}

/*
===============
Sys_IOCTLSocket
===============
*/
int Sys_IOCTLSocket( socket_t _Socket, long _Command, int* _Arg )
{
	return NET_WSIOCTLSocket(_Socket, _Command, _Arg);
}

/*
===============
Sys_GetSocketError
===============
*/
int Sys_GetSocketError( void )
{
	return NET_WSGetLastError();
}

#endif //_WIN32