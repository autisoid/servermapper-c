// log.h -- Log_ logging functions

#ifdef LOG_H_RECURSE_GUARD
#error Recursive header files inclusion detected in log.h
#else //LOG_H_RECURSE_GUARD

#define LOG_H_RECURSE_GUARD

#ifndef LOG_H_GUARD
#define LOG_H_GUARD

#ifdef _MSC_VER
#pragma once
#endif //_MSC_VER

#define LOG_FILE "sv_log.txt"

#define dprintf(_InputStream, _Format, ...) do { Log_FPrintf(_InputStream, _Format, ##__VA_ARGS__); Log_FPrintf(g_pLogFile, _Format, ##__VA_ARGS__); } while (0)

_EXTERN_C_BEGIN

extern FILE* g_pLogFile;

extern void Log_Init( void );
extern void Log_Shutdown( void );
extern void Log_VaFPrintf( /* _In_ */ FILE* _InputStream, /* _In_z_ _Printf_format_string_ */ const char* _Format, va_list _VarArgs );
extern void Log_FPrintf( /* _In_ */ FILE* _InputStream, /* _In_z_ _Printf_format_string_ */ const char* _Format, /* _In_opt_ */ ... );

_EXTERN_C_END

#endif //LOG_H_GUARD

#undef LOG_H_RECURSE_GUARD
#endif //LOG_H_RECURSE_GUARD