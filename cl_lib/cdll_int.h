//
// cdll_int.h	--	this file is an interface to our internal functions and their exposed analogues
//					the loader should not know about any of our types ( mostly )
//					e.g. the socket_t type. but boolean_t can be exposed.
//

#ifdef CDLL_INT_H_RECURSE_GUARD
#error Recursive header files inclusion detected in cdll_int.h
#else //CDLL_INT_H_RECURSE_GUARD

#define CDLL_INT_H_RECURSE_GUARD

#ifndef CDLL_INT_H_GUARD
#define CDLL_INT_H_GUARD

#ifdef _MSC_VER
#pragma once
#endif //_MSC_VER

//#define SM_CLIENT_ARE_WE_BUILDING_A_STATIC_LIBRARY 1

#ifndef _EXTERN_C_BEGIN
#define _EXTERN_C_BEGIN extern "C" {
#endif //!_EXTERN_C_BEGIN

#ifndef _EXTERN_C_END
#define _EXTERN_C_END }
#endif //!_EXTERN_C_END

#ifdef _WIN32
typedef SOCKET Qsocket_t;
#else //!_WIN32
typedef int Qsocket_t;
#endif //_WIN32

#if SM_CLIENT_ARE_WE_BUILDING_A_STATIC_LIBRARY
#ifdef __linux__
#error "Implement me"
#elif defined(_WIN32) //!__linux__ and defined(_WIN32)
#define EXPORT __declspec(dllexport)
#endif //__linux__
#else //!SM_CLIENT_ARE_WE_BUILDING_A_STATIC_LIBRARY
#define EXPORT
#endif //SM_CLIENT_ARE_WE_BUILDING_A_STATIC_LIBRARY

#define LDR_IFACE_VERSION 1

_EXTERN_C_BEGIN

/*
	Resolve import function callback

	Called from CL_PARSEFN.C inside s2c_import message parse callback.
	Don't set _ResultAddress (or set it to 0) if the _FunctionName hasn't been found inside _LibraryName for some reason.
*/
typedef void(*pfnResolveImport_t)( const char* _LibraryName, const char* _FunctionName, uintptr_t* _ResultAddress );
typedef void(*pfnCL_SetResolveImportFunction_t)( pfnResolveImport_t _Fun ); // Internal

typedef struct basic_ldr_data_s 
{
	size_t m_cbSizeOfImage;
	uintptr_t m_cbEntryPointRVA, m_cbImageBase;
	struct basic_ldr_data_s* m_pNext;

	// reserved for internal usage
	void* m_pReserved;
} basic_ldr_data_t;

//
// cdll_exp.c
//
typedef struct
{
	void(*m_pfnCL_SetConnectInfo)( char* _IPAddress, unsigned short _Port );
	void(*m_pfnCL_SetAuthData)( char* _Username, char* _Password, char* _HardwareId );
	int(*m_pfnCL_GetUserId)( void );
	int(*m_pfnCL_IsThisADebugBuild)( void );
	int(*m_pfnCL_InitEx)( void );
	int(*m_pfnCL_Authorize)( void );
	int(*m_pfnCL_HasSuccessfullyAuthorized)( void );
	int(*m_pfnCL_CheckException)( void );
	void(*m_pfnCL_Shutdown)( void );
	void(*m_pfnCL_SendBasicLdrDataRequestPacket)( const char* _DllName );
	basic_ldr_data_t* (*m_pfnCL_FindBasicLdrDataEntry)( const char* _DllName );
	pfnCL_SetResolveImportFunction_t m_pfnCL_SetResolveImportFunction;
	void(*m_pfnCL_ManualMap)( const char* _DllName, uintptr_t _NewBase );
	unsigned char* (*m_pfnCL_GetManuallyMappedDllData)( const char* _DllName );
	Qsocket_t(*m_pfnCL_GetNetSocket)( void );
	int(*m_pfnCL_HasConnectionlessPacketSucceeded)( void );
} cl_exposedfuncs_t;

//
// cdll_int.c
//
void EXPORT CLdr_Init( cl_exposedfuncs_t* _WantedFuncs, int _LoaderInterfaceVersion );

_EXTERN_C_END

#endif //CDLL_INT_H_GUARD

#undef CDLL_INT_H_RECURSE_GUARD
#endif //CDLL_INT_H_RECURSE_GUARD