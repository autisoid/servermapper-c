// log.c -- logging functions

#include "common.h"
#include "log.h"

FILE* g_pLogFile = NULL;

void Log_Init( void )
{
	errno_t iErrorCode = fopen_s(&g_pLogFile, LOG_FILE, "w+"); // overwrite everything there

	if (iErrorCode || !g_pLogFile)
	{
		fprintf(stderr, "%s: failure opening " LOG_FILE " for writing (overwrite)\n", __func__);
		return;
	}

	iErrorCode = freopen_s(&g_pLogFile, LOG_FILE, "a", g_pLogFile); // re-open for appending

	if (iErrorCode || !g_pLogFile)
	{
		fprintf(stderr, "%s: failure opening " LOG_FILE " for writing (overwrite)\n", __func__);
		return;
	}

	Log_FPrintf(g_pLogFile, "%s: success. this is a test message 1 2 3\n", __func__);
}

void Log_Shutdown( void )
{
	if (g_pLogFile)
	{
		fflush(g_pLogFile);
		fclose(g_pLogFile);
	}
}

void Log_VaFPrintf( /* _In_ */ FILE* _InputStream, /* _In_z_ _Printf_format_string_ */ const char* _Format, va_list _VarArgs )
{
	vfprintf(_InputStream, _Format, _VarArgs);
}

void Log_FPrintf( /* _In_ */ FILE* _InputStream, /* _In_z_ _Printf_format_string_ */ const char* _Format, /* _In_opt_ */ ... )
{
	va_list pVarArgs = NULL;

	va_start(pVarArgs, _Format);
	Log_VaFPrintf(_InputStream, _Format, pVarArgs);
	va_end(pVarArgs);
}