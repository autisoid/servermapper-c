// mapper_shared.c -- mapper shared structs/funcs between the client and the server

#include "common.h"
#include "mapper_shared.h"

/*
===============
Mapper_FindModule

Finds _ModuleName in the modules linked list in _WantedDll.
===============
*/
client_module_t* Mapper_FindModule( client_wanted_dll_t* _WantedDll, const char* _ModuleName )
{
	client_module_t* pCurrent = _WantedDll->m_pModulesHead;

	while (pCurrent)
	{
		if (!Q_strcasecmp(pCurrent->m_pszModuleName, _ModuleName))
		{
			return pCurrent;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return NULL;
}

/*
===============
Mapper_AddModule

Adds _ModuleName to the modules linked list chain in _WantedDll.
===============
*/
client_module_t* Mapper_AddModule( client_wanted_dll_t* _WantedDll, const char* _ModuleName )
{
	client_module_t* pResult = NULL;

	pResult = (client_module_t*)malloc(sizeof(client_module_t));
	if (!pResult)
	{
		fprintf(stderr, "%s: out of memory\n", __func__);
		return NULL;
	}
	memset(pResult, 0, sizeof(client_module_t));
	pResult->m_pszModuleName = COM_StringDuplicate(_ModuleName);

	if (!_WantedDll->m_pModulesHead)
	{
		_WantedDll->m_pModulesHead = _WantedDll->m_pModulesTail = pResult;
	}
	else
	{
		_WantedDll->m_pModulesTail->m_pNext = pResult;
		_WantedDll->m_pModulesTail = pResult;
	}

	return pResult;
}

/*
===============
SV_AddImport
===============
*/
boolean_t Mapper_AddImport( client_module_t* _Module, const char* _FunctionName, uintptr_t _Address )
{
	client_import_t* pImport;
	
	if (!_Module || !_FunctionName)
	{
		return FALSE;
	}

	pImport = (client_import_t*)malloc(sizeof(client_import_t));

	if (!pImport)
	{
		fprintf(stderr, "%s: out of memory\n", __func__);
		return FALSE;
	}

	memset(pImport, 0, sizeof(client_import_t));

	pImport->m_pszFunctionName = COM_StringDuplicate(_FunctionName);

	if (!_Module->m_pImportsHead)
	{
		_Module->m_pImportsHead = _Module->m_pImportsTail = pImport;
	}
	else
	{
		_Module->m_pImportsTail->m_pNext = pImport;
		_Module->m_pImportsTail = pImport;
	}

	return TRUE;
}

/*
===============
SV_ClearImports
===============
*/
void Mapper_ClearModulesAndImports( client_wanted_dll_t* _WantedDll )
{
	client_module_t* pCurrentModule = _WantedDll->m_pModulesHead;
	client_module_t* pNextModule;
	client_import_t* pCurrentImport;
	client_import_t* pNextImport;

	while (pCurrentModule)
	{
		pNextModule = pCurrentModule->m_pNext;
		pCurrentImport = pCurrentModule->m_pImportsHead;

		while (pCurrentImport)
		{
			pNextImport = pCurrentImport->m_pNext;

			if (pCurrentImport->m_pszFunctionName)
				free(pCurrentImport->m_pszFunctionName);

			free(pCurrentImport);

			pCurrentImport = pNextImport;
		}

		free(pCurrentModule);

		pCurrentModule = pNextModule;
	}
}