// mapper_exp.h -- mapper shared structs/funcs between the client and the server

#ifdef MAPPER_EXP_H_RECURSE_GUARD
#error Recursive header files inclusion detected in mapper_exp.h
#else //MAPPER_EXP_H_RECURSE_GUARD

#define MAPPER_EXP_H_RECURSE_GUARD

#ifndef MAPPER_EXP_H_GUARD
#define MAPPER_EXP_H_GUARD

#ifdef _MSC_VER
#pragma once
#endif //_MSC_VER

typedef struct client_import_s
{
	char*					m_pszFunctionName;
	uintptr_t				m_ullFunctionAddress;
	struct client_import_s* m_pNext;
} client_import_t;

typedef struct client_module_s
{
	char*						m_pszModuleName;
	client_import_t*			m_pImportsHead;
	client_import_t*			m_pImportsTail;
	struct client_module_s*		m_pNext;
} client_module_t;

typedef struct client_wanted_dll_s
{
	char* m_pszDllName;
	client_module_t* m_pModulesHead;
	client_module_t* m_pModulesTail;
	struct client_wanted_dll_s* m_pNext;
} client_wanted_dll_t;

_EXTERN_C_BEGIN

client_module_t* Mapper_FindModule( client_wanted_dll_t* _WantedDll, const char* _ModuleName );
client_module_t* Mapper_AddModule( client_wanted_dll_t* _WantedDll, const char* _ModuleName );
boolean_t Mapper_AddImport( client_module_t* _Module, const char* _FunctionName, uintptr_t _Address );
void Mapper_ClearModulesAndImports( client_wanted_dll_t* _WantedDll );

_EXTERN_C_END

#endif //MAPPER_EXP_H_GUARD

#undef MAPPER_EXP_H_RECURSE_GUARD
#endif //MAPPER_EXP_H_RECURSE_GUARD