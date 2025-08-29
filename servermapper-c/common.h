#ifndef COMMON_H_GUARD
#define COMMON_H_GUARD

#ifndef __linux__
#ifdef linux
#define __linux__ 1
#endif //linux
#endif //!__linux__

#ifndef linux
#ifdef __linux__
#define linux 1
#endif //__linux__
#endif //!linux

#ifdef __cplusplus
#define _EXTERN_C_BEGIN extern "C" {
#define _EXTERN_C_END }
#else
#define _EXTERN_C_BEGIN
#define _EXTERN_C_END
#endif //__cplusplus

#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS 1
#define _CRT_NONSTDC_NO_DEPRECATE 1
#endif //_MSC_VER

#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <locale.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN // Exclude rarely-used stuff from Windows headers.
#define WIN32_EXTRALEAN		// Not sure if this does anything but let it be here.
#define VC_EXTRALEAN		// Same.
#include <Winsock2.h>
#include <Ws2tcpip.h>
#include <Windows.h>
typedef SOCKET socket_t;

#define Q_EWOULDBLOCK WSAEWOULDBLOCK
#elif defined(__linux__) //!_WIN32 and defined(__linux__)
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int socket_t;

#define Q_EWOULDBLOCK EWOULDBLOCK
#endif //_WIN32

#ifndef TRUE
#define BOOLEAN_CAN_BE_ONE_BYTE
#define TRUE ((unsigned char) 1)
#define FALSE ((unsigned char) 0)
#endif //TRUE

#ifdef BOOLEAN_CAN_BE_ONE_BYTE
typedef unsigned char boolean_t;
#else //!BOOLEAN_CAN_BE_ONE_BYTE
typedef int boolean_t;
#endif //BOOLEAN_CAN_BE_ONE_BYTE

#include "smsvcldef.h"

typedef struct sizebuf_s sizebuf_t;

typedef unsigned char Q_byte;

#ifdef _WIN32
#define Sys_DoWindowsSocketCleanup NET_WSCleanup
#endif //_WIN32

#ifdef __linux__
#define Sys_DoWindowsSocketCleanup()
#endif //__linux__

#ifndef Q_ARRAYSIZE
#define Q_ARRAYSIZE(_Array) ( sizeof(_Array) / sizeof(_Array[ 0 ]) )
#endif //Q_ARRAYSIZE

#ifdef _MSC_VER
#define _MSC_SPEC(...) __VA_ARGS__
#else //!_MSC_VER
#define _MSC_SPEC(...)
#endif //_MSC_VER

#define Q_offsetof(_Klass, _Field) ((size_t)(&(((_Klass*)100000)->_Field) - 100000)) // GCC will cock on us if we use 0 as base pointer
#define Q_offset_of(_Klass, _Field) Q_offsetof(_Klass, _Field)
#define FIELD_SIZE(_Type, _Field) (sizeof(((_Type*)100000)->_Field)) // GCC will cock on us if we use 0 as base pointer
#define FIELD_WIDTH(_Type, _Field) (FIELD_SIZE(_Type, _Field) - 1)

_EXTERN_C_BEGIN

extern boolean_t g_fWasCtrlCPressed;

extern void COM_Munge3( unsigned char* _Data, int _Len, int _Seq );
extern void COM_UnMunge3( unsigned char* _Data, int _Len, int _Seq );
extern void COM_HoldbackPacket( transactions_t* _Transactions, char* _PacketData, int _PacketSize, int _PacketId );
extern int COM_SuccessfulTransaction( transactions_t* _Transactions, int _PacketId );
extern void COM_SuccessfullyTransmitted( transactions_t* _Transactions, int _PacketId );
extern boolean_t COM_IsSuccessfullyTransmitted( transactions_t* _Transactions, int _PacketId );
extern boolean_t COM_IsPrime( int _Number);
extern int COM_PowMod( int _Base, unsigned int _Power, int _Mod );
extern int COM_FindPrimitiveRoot( int _Number );
extern float COM_ReverseSquareRoot( float _Number );
extern float COM_SquareRoot( float _Number );
extern boolean_t COM_BasicXorEncryptDecrypt( void* _UserData, void* _Buffer, size_t _IntBufSz, size_t _BufferSz, boolean_t _IsSigned );
extern void COM_CtrlCHandler( int _Signal );
extern void COM_Init( void );
extern char* COM_StringDuplicate( const char* _String );

_EXTERN_C_END

#endif //COMMON_H_GUARD