// sys.h -- defines for Sys_ functions (sys_win.c, sys_linux.c, sys_dll.cpp, sys_dll2.cpp, common.c)

#ifndef SYS_H_GUARD
#define SYS_H_GUARD

_EXTERN_C_BEGIN

// sys_win.c or sys_linux.c
void Sys_Init( void );
void Sys_Frame( void );
void Sys_Sleep( unsigned int _Msec );
int Sys_CloseSocket( socket_t _Socket );
int Sys_IOCTLSocket( socket_t _Socket, long _Command, int* _Arg );
int Sys_GetSocketError( void );
void Sys_Shutdown( void );
unsigned int Sys_GetCurrentTimeInMillis( void );

// common.c
void Sys_Error( const char* _Format, ... );
char* Sys_InetNtoa( struct in_addr _Addr );

_EXTERN_C_END

#ifdef _WIN32
extern struct CTimer* g_pTimer;
#endif //_WIN32

#endif //SYS_H_GUARD