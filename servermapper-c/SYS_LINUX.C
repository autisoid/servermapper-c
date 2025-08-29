// sys_linux.c -- Linux-specific implementations of Sys_ functions

#include "common.h" //include common.h before the __linux__ check because we do some tricks there

#ifdef __linux__

#include "sys.h"

/*
===============
Sys_Init
===============
*/
void Sys_Init( void )
{
	;
}

/*
===============
Sys_Frame
===============
*/
void Sys_Frame( void )
{
	;
}

/*
===============
Sys_Sleep
===============
*/
void Sys_Sleep( unsigned int _Msec )
{
	struct timespec ts;
	int iResult;

	if (_Msec < 0)
	{
		return;
	}

	ts.tv_sec = _Msec / 1000;
	ts.tv_nsec = (_Msec % 1000) * 1000000;

	do
	{
		iResult = nanosleep(&ts, &ts);
	}
	while (iResult && errno == EINTR);
}

/*
===============
Sys_CloseSocket
===============
*/
int Sys_CloseSocket( socket_t _Socket )
{
	return close(_Socket);
}

/*
===============
Sys_IOCTLSocket
===============
*/
int Sys_IOCTLSocket( socket_t _Socket, long _Command, int* _Arg )
{
	return ioctl(_Socket, _Command, _Arg);
}

/*
===============
Sys_GetSocketError
===============
*/
int Sys_GetSocketError(void)
{
	return errno;
}

#endif //__linux__