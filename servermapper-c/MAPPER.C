// mapper.c -- the actual PE mapper

#include "common.h"
#include "mapper.h"

#define PE_HDR_MAGIC (unsigned long)0x00004550 // PE\0\0

#define RVA_TO_PTR(_Entry, _RVA) (((_RVA) >= (_Entry)->m_cbSizeOfImage) ? (NULL) : ((_Entry)->m_puchMappedBinary + _RVA))
#define Q_MAKEWORD(a, b)      ((WORD)(((BYTE)(((DWORD_PTR)(a)) & 0xff)) | ((WORD)((BYTE)(((DWORD_PTR)(b)) & 0xff))) << 8))
#define Q_MAKELONG(a, b)      ((LONG)(((WORD)(((DWORD_PTR)(a)) & 0xffff)) | ((DWORD)((WORD)(((DWORD_PTR)(b)) & 0xffff))) << 16))
#define Q_LOWORD(l)           ((WORD)(((DWORD_PTR)(l)) & 0xffff))
#define Q_HIWORD(l)           ((WORD)((((DWORD_PTR)(l)) >> 16) & 0xffff))
#define Q_LOBYTE(w)           ((BYTE)(((DWORD_PTR)(w)) & 0xff))
#define Q_HIBYTE(w)           ((BYTE)((((DWORD_PTR)(w)) >> 8) & 0xff))

boolean_t Mapper_ParseRelocs( pe_mapped_binary_t* _Entry, uintptr_t _RelocRVA, size_t _RelocSize );
boolean_t Mapper_ParseImports( pe_mapped_binary_t* _Entry, uintptr_t _ImportRva, size_t _ImportSize );

typedef struct pe_mapped_binary_list_s
{
	pe_mapped_binary_t* m_pBinary;
	struct pe_mapped_binary_list_s* m_pNext;
} pe_mapped_binary_list_t;

pe_mapped_binary_list_t* g_pHead;
pe_mapped_binary_list_t* g_pTail;

/*
===============
Mapper_Init
===============
*/
pe_mapped_binary_t* Mapper_Init( const char* _FilePath )
{
	pe_mapped_binary_t*			pResult;
	errno_t						nErrorCode;
	size_t						cbFileSize, cbRead;
	long						lPreviousPosition;
	PIMAGE_DOS_HEADER			pDosHeader;
	PIMAGE_NT_HEADERS32			pNtHeaders;
	PIMAGE_NT_HEADERS64			pNtHeaders64;
	PIMAGE_FILE_HEADER			pFileHeader;
	PIMAGE_OPTIONAL_HEADER32	pOptionalHeader;
	PIMAGE_OPTIONAL_HEADER64	pOptionalHeader64;
	PIMAGE_SECTION_HEADER		pSectionHeader;
	size_t						cbNumberOfSections, cbSizeOfOptionalHdr, cbImportSize, cbRelocSize;
	unsigned short				usIndex;
	uintptr_t					cbImportRVA, cbRelocRVA;

	pResult = (pe_mapped_binary_t*)malloc(sizeof(pe_mapped_binary_t));

	if (!pResult)
	{
		Sys_Error("%s: failure allocing memory for pe_mapped_binary_t structure (%zd bytes)", __func__, sizeof(pe_mapped_binary_t));
		return NULL;
	}

	memset(pResult, 0, sizeof(pe_mapped_binary_t));

	pResult->m_pszFileName = COM_StringDuplicate(_FilePath);

	if (!pResult->m_pszFileName)
	{
		Sys_Error("%s: failure allocing memory for the file name (%zd)", __func__, strlen(_FilePath) + 1);

		Mapper_Destroy(pResult);

		return NULL;
	}

	nErrorCode = fopen_s(&pResult->m_pTheFile, pResult->m_pszFileName, "rb");
	if (nErrorCode || !pResult->m_pTheFile)
	{
		Sys_Error("%s: failure opening \"%s\" for reading\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}
	lPreviousPosition = ftell(pResult->m_pTheFile);

	fseek(pResult->m_pTheFile, 0, SEEK_SET);
	fflush(pResult->m_pTheFile);

	fseek(pResult->m_pTheFile, 0, SEEK_END);
	fflush(pResult->m_pTheFile);

	cbFileSize = ftell(pResult->m_pTheFile);

	fseek(pResult->m_pTheFile, lPreviousPosition, SEEK_SET);
	fflush(pResult->m_pTheFile);

	pResult->m_puchFileContents = (unsigned char*)malloc(cbFileSize * sizeof(*pResult->m_puchFileContents));
	if (!pResult->m_puchFileContents)
	{
		Sys_Error("%s: failure allocing %zd bytes needed for storing the file contents\n", __func__, cbFileSize);

		Mapper_Destroy(pResult);

		return NULL;
	}

	cbRead = fread_s(pResult->m_puchFileContents, cbFileSize, sizeof(*pResult->m_puchFileContents), cbFileSize, pResult->m_pTheFile);
	if (cbRead != cbFileSize)
	{
		Sys_Error("%s: cbRead ain't equal to cbFileSize (cbRead: %zd, cbFileSize: %zd), what's the problem?\n", __func__, cbRead, cbFileSize);

		Mapper_Destroy(pResult);

		return NULL;
	}

	pDosHeader = (PIMAGE_DOS_HEADER)pResult->m_puchFileContents;
	if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE)
	{
		Sys_Error("%s: pDosHeader->e_magic isn't MZ for \"%s\"!\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}

	pNtHeaders = (PIMAGE_NT_HEADERS32)(pResult->m_puchFileContents + pDosHeader->e_lfanew);

	if (pNtHeaders->Signature != PE_HDR_MAGIC)
	{
		Sys_Error("%s: pNtHeaders->Signature isn't PE\\0\\0 for \"%s\"!\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}

	pFileHeader = &pNtHeaders->FileHeader;
#if DISABLE_X64_SUPPORT
	if (pFileHeader->Machine != IMAGE_FILE_MACHINE_I386)
	{
		fprintf(stderr, "%s: we don't support x64 .DLLs\n", __func__);

		Mapper_Destroy(pResult);

		return NULL;
	}
#endif
	if ((pFileHeader->Characteristics & IMAGE_FILE_DLL) == 0)
	{
		Sys_Error("%s: \"%s\" isn't a .DLL!\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}

	pOptionalHeader = &pNtHeaders->OptionalHeader;
#if !DISABLE_X64_SUPPORT
	if (pOptionalHeader->Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
	{
		pResult->m_fIs64BitImage = TRUE;
		pNtHeaders64 = (PIMAGE_NT_HEADERS64)pNtHeaders;
		pOptionalHeader64 = &pNtHeaders64->OptionalHeader;

		pNtHeaders = NULL; // set to null so in case we access the 32-bit headers we'll get a crash
		pOptionalHeader = NULL;

		cbImportRVA		= pOptionalHeader64->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
		cbImportSize	= pOptionalHeader64->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
		cbRelocRVA		= pOptionalHeader64->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
		cbRelocSize		= pOptionalHeader64->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

		pResult->m_cbImageBase = pOptionalHeader64->ImageBase;
		pResult->m_cbSizeOfImage = pOptionalHeader64->SizeOfImage;
		pResult->m_cbEntryPointRVA = pOptionalHeader64->AddressOfEntryPoint;
		pResult->m_cbSizeOfHeaders = pOptionalHeader64->SizeOfHeaders;
	}
	else
#endif //not DISABLE_X64_SUPPORT
	if (pOptionalHeader->Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
	{
		pNtHeaders64 = NULL;
		pOptionalHeader64 = NULL;
		// pOptionalHeader stays unmodified

		cbImportRVA = pOptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
		cbImportSize = pOptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
		cbRelocRVA = pOptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
		cbRelocSize = pOptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

		pResult->m_cbImageBase = pOptionalHeader->ImageBase;
		pResult->m_cbSizeOfImage = pOptionalHeader->SizeOfImage;
		pResult->m_cbEntryPointRVA = pOptionalHeader->AddressOfEntryPoint;
		pResult->m_cbSizeOfHeaders = pOptionalHeader->SizeOfHeaders;
	}
	else
	{
		Sys_Error("%s: \"%s\" has invalid OptionalHeader.Magic!\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}

	if (!pResult->m_cbSizeOfImage || !pResult->m_cbSizeOfHeaders || pResult->m_cbSizeOfImage < pResult->m_cbSizeOfHeaders)
	{
		Sys_Error("%s: \"%s\" is an invalid PE file! It has invalid PE sizes. (Either SizeOfImage or SizeOfHeaders)\n", __func__, pResult->m_pszFileName);

		Mapper_Destroy(pResult);

		return NULL;
	}

	pResult->m_puchMappedBinary = (unsigned char*)malloc(pResult->m_cbSizeOfImage);
	if (!pResult->m_puchMappedBinary)
	{
		Sys_Error("%s: failure allocing %zd bytes\n", __func__, pResult->m_cbSizeOfImage);

		Mapper_Destroy(pResult);

		return NULL;
	}
	(void)memmove(pResult->m_puchMappedBinary, pResult->m_puchFileContents, (pResult->m_cbSizeOfHeaders <= cbFileSize) ? pResult->m_cbSizeOfHeaders : cbFileSize);

	cbNumberOfSections = pFileHeader->NumberOfSections;
	cbSizeOfOptionalHdr = pFileHeader->SizeOfOptionalHeader;
	pSectionHeader = (PIMAGE_SECTION_HEADER)(((unsigned char*)pOptionalHeader) + cbSizeOfOptionalHdr);

	for (usIndex = 0; usIndex < cbNumberOfSections; ++usIndex)
	{
		size_t cbVirtualAddress	= pSectionHeader[usIndex].VirtualAddress;
		size_t cbVirtualSz		= pSectionHeader[usIndex].Misc.VirtualSize;
		size_t cbRaw			= pSectionHeader[usIndex].PointerToRawData;
		size_t cbRawSz			= pSectionHeader[usIndex].SizeOfRawData;
		size_t cbSizeToMap		= cbRawSz;
		size_t cbFit;

		if (cbVirtualSz && cbVirtualSz < cbSizeToMap) cbSizeToMap = cbVirtualSz;

		if (cbSizeToMap == 0) continue;

		if (cbRaw >= cbFileSize) continue;
		if (cbVirtualAddress >= (size_t)pResult->m_cbSizeOfImage) continue;

		cbFit = cbSizeToMap;
		if (cbRaw + cbFit > cbFileSize) cbFit = cbFileSize - cbRaw;
		if (cbVirtualAddress + cbFit > (size_t)pResult->m_cbSizeOfImage) cbFit = (size_t)pResult->m_cbSizeOfImage - cbVirtualAddress;

		if (cbFit > 0)
		{
			memcpy(pResult->m_puchMappedBinary + cbVirtualAddress, pResult->m_puchFileContents + cbRaw, cbFit);
		}
	}

	if (cbImportRVA && cbImportSize)
	{
		if (!Mapper_ParseImports(pResult, cbImportRVA, cbImportSize))
		{
			fprintf(stderr, "%s: failed to parse imports for \"%s\"!\n", __func__, _FilePath);

			Mapper_Destroy(pResult);

			return NULL;
		}
	}

	if (cbRelocRVA && cbRelocSize)
	{
		if (!Mapper_ParseRelocs(pResult, cbRelocRVA, cbRelocSize))
		{
			fprintf(stderr, "%s: failed to parse relocations for \"%s\"!\n", __func__, _FilePath);

			Mapper_Destroy(pResult);

			return NULL;
		}
	}

	fprintf(stdout, "%s: all ok (cbFileSize: %zd, cbRead: %zd)\n", __func__, cbFileSize, cbRead);

	return pResult;
}

boolean_t Mapper_SelfTestResolveImport( const char* _ModuleName, const char* _Function, uintptr_t* _ResultAddress, void* _UserData )
{
	HMODULE hMod;
	FARPROC pResult;

	if (!_ModuleName || !_Function || !_ResultAddress)
		return FALSE;

	hMod = GetModuleHandleA(_ModuleName);
	if (!hMod)
	{
		hMod = LoadLibraryA(_ModuleName);
	}
	if (!hMod)
	{
		return FALSE;
	}
	if (_Function[0] == '#')
	{
		WORD wOrdinal = (WORD)strtoul(_Function + 1, NULL, 10);
		pResult = GetProcAddress(hMod, MAKEINTRESOURCEA(wOrdinal));
	}
	else
	{
		pResult = GetProcAddress(hMod, _Function);
	}
	if (!pResult)
		return FALSE;

	*_ResultAddress = (uintptr_t)pResult;

	return TRUE;
}

void Mapper_Destroy( pe_mapped_binary_t* _Entry )
{
	size_t cbIndex, cbIndex2;
	CModuleImports* pMod;

	if (!_Entry)
		return;

	if (_Entry->m_pszFileName)
	{
		free(_Entry->m_pszFileName);
		_Entry->m_pszFileName = NULL;
	}

	if (_Entry->m_puchFileContents)
	{
		free(_Entry->m_puchFileContents);
		_Entry->m_puchFileContents = NULL;
	}

	if (_Entry->m_puchMappedBinary)
	{
		free(_Entry->m_puchMappedBinary);
		_Entry->m_puchMappedBinary = NULL;
	}

	if (_Entry->m_pTheFile)
	{
		fflush(_Entry->m_pTheFile);
		fclose(_Entry->m_pTheFile);
		_Entry->m_pTheFile = NULL;
	}

	if (_Entry->m_rgTheModules)
	{
		for (cbIndex = 0; cbIndex < _Entry->m_cbModuleCount; ++cbIndex)
		{
			pMod = &_Entry->m_rgTheModules[cbIndex];

			if (pMod->m_pszModName)
			{
				free(pMod->m_pszModName);
				pMod->m_pszModName = NULL;
			}

			if (!pMod->m_rgEntries) continue;

			for (cbIndex2 = 0; cbIndex2 < pMod->m_cbCount; ++cbIndex2)
			{
				if (!pMod->m_rgEntries[cbIndex2].m_pszFunctionName)
					continue;

				free(pMod->m_rgEntries[cbIndex2].m_pszFunctionName);
			}

			free(pMod->m_rgEntries);
		}

		free(_Entry->m_rgTheModules);
		_Entry->m_rgTheModules = NULL;
	}

	if (_Entry->m_rgTheRelocs)
	{
		free(_Entry->m_rgTheRelocs);
		_Entry->m_rgTheRelocs = NULL;
	}

	free(_Entry);
}

boolean_t Mapper_LoadUpDllsFromThisFile( const char* _FileName )
{
	FILE* pfInput;
	errno_t nErrorCode;
	char rgchReadBuffer[MAX_PATH];
	char* pszCurrentLine;
	pe_mapped_binary_t* pCurrentBinary;
	pe_mapped_binary_list_t* pEntry;
	size_t cbNumLoaded = 0;

	if (!_FileName) return FALSE;

	nErrorCode = fopen_s(&pfInput, _FileName, "rb");

	if (nErrorCode || !pfInput)
	{
		fprintf(stderr, "%s: failure opening \"%s\" for reading!\n", __func__, _FileName);

		return FALSE;
	}

	while ((pszCurrentLine = fgets(rgchReadBuffer, sizeof(rgchReadBuffer), pfInput)))
	{
		if (strrchr(pszCurrentLine, '\r'))
		{
			pszCurrentLine[strcspn(pszCurrentLine, "\r")] = '\0'; // fgets memes
		}
		if (strrchr(pszCurrentLine, '\n'))
		{
			pszCurrentLine[strcspn(pszCurrentLine, "\n")] = '\0';
		}

		pCurrentBinary = Mapper_Init(pszCurrentLine);
		if (!pCurrentBinary)
		{
			fprintf(stderr, "%s: failure loading \"%s\"\n", __func__, pszCurrentLine);
			continue;
		}
		pEntry = (pe_mapped_binary_list_t*)malloc(sizeof(pe_mapped_binary_list_t));
		if (!pEntry)
		{
			fprintf(stderr, "%s: failure allocing %zd bytes needed for pe_mapped_binary_list_t struc\n", __func__, sizeof(pe_mapped_binary_list_t));
			Mapper_Destroy(pCurrentBinary);
			continue;
		}
		memset(pEntry, 0, sizeof(pe_mapped_binary_list_t));

		pEntry->m_pBinary = pCurrentBinary;
		
		if (!g_pHead)
		{
			g_pHead = g_pTail = pEntry;
		}
		else
		{
			g_pTail->m_pNext = pEntry;
			g_pTail = pEntry;
		}

		cbNumLoaded++;
	}

	fprintf(stdout, "%s: loaded %zd entries from \"%s\"\n", __func__, cbNumLoaded, _FileName);
	fclose(pfInput);

	return TRUE;
}

pe_mapped_binary_t* Mapper_FindThisEntryInLoadedDlls( const char* _FileName )
{
	pe_mapped_binary_list_t* pCurrent = g_pHead;

	while (pCurrent)
	{
		if (!Q_strcasecmp(pCurrent->m_pBinary->m_pszFileName, _FileName))
		{
			return pCurrent->m_pBinary;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return NULL;
}

void Mapper_FreeAllEntries( void )
{
	pe_mapped_binary_list_t* pCurrent = g_pHead;
	pe_mapped_binary_list_t* pNext;

	while (pCurrent)
	{
		pNext = pCurrent->m_pNext;

		Mapper_Destroy(pCurrent->m_pBinary);
		free(pCurrent);

		pCurrent = pNext;
	}
}

//==========================================================================
// The functions below are unexposed (i.e. they're not defined in mapper.h)
//==========================================================================

CModuleImports* Mapper_FindModuleInBinary( pe_mapped_binary_t* _Binary, const char* _Name )
{
	size_t cbIndex;

	for (cbIndex = 0; cbIndex < _Binary->m_cbModuleCount; ++cbIndex)
	{
		if (!Q_strcasecmp(_Binary->m_rgTheModules[cbIndex].m_pszModName, _Name))
		{
			return &_Binary->m_rgTheModules[cbIndex];
		}
	}
	return NULL;
}

CModuleImports* Mapper_AddModuleToBinary( pe_mapped_binary_t* _Binary, const char* _Name )
{
	CModuleImports* pModule = Mapper_FindModuleInBinary(_Binary, _Name);
	CModuleImports* pTemp;
	size_t cbNewCap;

    if (pModule) return pModule;

    if (_Binary->m_cbModuleCount == _Binary->m_cbModuleCap)
	{
		cbNewCap = _Binary->m_cbModuleCap ? _Binary->m_cbModuleCap * 2 : 8;
        pTemp = (CModuleImports*)realloc(_Binary->m_rgTheModules, cbNewCap * sizeof(CModuleImports));
        if (!pTemp) return NULL;
        _Binary->m_rgTheModules = pTemp;
		_Binary->m_cbModuleCap = cbNewCap;
    }

    pModule = &_Binary->m_rgTheModules[_Binary->m_cbModuleCount++];

	//memset(pModule, 0, sizeof(CModuleImports));

    pModule->m_pszModName = COM_StringDuplicate(_Name);
    pModule->m_rgEntries = NULL;
    pModule->m_cbCount = pModule->m_cbCap = 0;

    return pModule;
}

boolean_t Mapper_AddImportToModule( CModuleImports* _Module, const char* _FunctionName, uintptr_t _IatRva )
{
	size_t cbNewCap;
	CImportEntry* pTemp;

	if (_Module->m_cbCount == _Module->m_cbCap)
	{
		cbNewCap = _Module->m_cbCap ? _Module->m_cbCap * 2 : 8;
		pTemp = (CImportEntry*)realloc(_Module->m_rgEntries, cbNewCap * sizeof(CImportEntry));
		if (!pTemp) return FALSE;
		_Module->m_rgEntries = pTemp;
		_Module->m_cbCap = cbNewCap;
	}

	_Module->m_rgEntries[_Module->m_cbCount].m_pszFunctionName = COM_StringDuplicate(_FunctionName);
	_Module->m_rgEntries[_Module->m_cbCount].m_ullIatRva = _IatRva;
	_Module->m_cbCount++;

	return TRUE;
}

boolean_t Mapper_AddReloc( pe_mapped_binary_t* _Entry, uintptr_t _RVA, unsigned int _Type )
{
	size_t cbNewCap;
	RelocEntry_c* pTemp;

    if (_Entry->m_cbRelocCount == _Entry->m_cbRelocCap)
	{
        cbNewCap = _Entry->m_cbRelocCap ? _Entry->m_cbRelocCap * 2 : 32;
		pTemp = (CRelocEntry*)realloc(_Entry->m_rgTheRelocs, cbNewCap * sizeof(CRelocEntry));
        if (!pTemp) return FALSE;
		_Entry->m_rgTheRelocs = pTemp;
		_Entry->m_cbRelocCap = cbNewCap;
    }

    _Entry->m_rgTheRelocs[_Entry->m_cbRelocCount].m_cbRva = _RVA;
    _Entry->m_rgTheRelocs[_Entry->m_cbRelocCount].m_wType = _Type;
	_Entry->m_cbRelocCount++;

    return TRUE;
}

boolean_t Mapper_ParseRelocs( pe_mapped_binary_t* _Entry, uintptr_t _RelocRVA, size_t _RelocSize)
{
    unsigned char* puchStart = RVA_TO_PTR(_Entry, _RelocRVA);
    unsigned char* puchEnd = puchStart ? puchStart + _RelocSize : NULL;
	PIMAGE_BASE_RELOCATION pBaseReloc;
	size_t dwEntryCount;
	PWORD pusEntries;

    if (!puchStart || !puchEnd) return TRUE; // no relocs

    while (puchStart + sizeof(IMAGE_BASE_RELOCATION) <= puchEnd)
	{
		pBaseReloc = (PIMAGE_BASE_RELOCATION)puchStart;
        if (pBaseReloc->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pBaseReloc->VirtualAddress == 0) break;

		dwEntryCount = (pBaseReloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
		pusEntries = (PWORD)(puchStart + sizeof(IMAGE_BASE_RELOCATION));

        for (size_t i = 0; i < dwEntryCount; ++i)
		{
            WORD wEntry = pusEntries[i];
            WORD wType = (wEntry >> 12) & 0xF;
            WORD wOffset  = wEntry & 0x0FFF;
            uintptr_t ullRva = pBaseReloc->VirtualAddress + wOffset;

			if (!Mapper_AddReloc(_Entry, ullRva, wType)) return FALSE;
        }

        puchStart += pBaseReloc->SizeOfBlock;
    }

    return TRUE;
}

boolean_t Mapper_ParseImports( pe_mapped_binary_t* _Entry, uintptr_t _ImportRva, size_t _ImportSize )
{
	unsigned char* puchStart = RVA_TO_PTR(_Entry, _ImportRva);
	unsigned char* puchEnd = puchStart + _ImportSize;
	PIMAGE_IMPORT_DESCRIPTOR pImportDescriptor;

	if (!puchStart || _ImportSize < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return TRUE; // no imports

	pImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)puchStart;

	while ((unsigned char*)(pImportDescriptor + 1) <= puchEnd)
	{
		const char* pszDllName;
		const char* pszSimplifiedDllName;
		CModuleImports* pModule;
		uintptr_t cbOFT, cbIAT;
		size_t cbIndex;
		char rgchNameBuffer[64];
		char* pszFuncId = NULL;

		if (!pImportDescriptor->Name && !pImportDescriptor->FirstThunk && !pImportDescriptor->OriginalFirstThunk) break;

		pszDllName = (const char*)RVA_TO_PTR(_Entry, pImportDescriptor->Name);
		if (!pszDllName) break;

		pszSimplifiedDllName = pszDllName;
		if (!Q_strncasecmp(pszSimplifiedDllName, "api-ms-", sizeof("api-ms-") - 1) || !Q_strncasecmp(pszSimplifiedDllName, "ext-ms-", sizeof("ext-ms-") - 1))
		{
			pszSimplifiedDllName = "ucrtbase.dll"; // replace MSVCRT with universal CRT
		}

		pModule = Mapper_AddModuleToBinary(_Entry, pszSimplifiedDllName);
		if (!pModule) return FALSE;

		cbOFT = pImportDescriptor->OriginalFirstThunk ? pImportDescriptor->OriginalFirstThunk : pImportDescriptor->FirstThunk;
		cbIAT = pImportDescriptor->FirstThunk;

		if (_Entry->m_fIs64BitImage)
		{
			PIMAGE_THUNK_DATA64 pOFT = (PIMAGE_THUNK_DATA64)RVA_TO_PTR(_Entry, cbOFT);

			if (!pOFT) break;

			for (cbIndex = 0;; ++cbIndex)
			{
				IMAGE_THUNK_DATA64 t = pOFT[cbIndex];

				if (t.u1.AddressOfData == 0) break;

				memset(rgchNameBuffer, 0, sizeof(rgchNameBuffer));

				if (IMAGE_SNAP_BY_ORDINAL64(t.u1.Ordinal))
				{
					WORD wOrdinal = (WORD)IMAGE_ORDINAL64(t.u1.Ordinal);
					_snprintf_s(rgchNameBuffer, sizeof(rgchNameBuffer), _TRUNCATE, "#%u", (unsigned)wOrdinal);
					pszFuncId = rgchNameBuffer;
				}
				else
				{
					PIMAGE_IMPORT_BY_NAME pImportByName = (PIMAGE_IMPORT_BY_NAME)RVA_TO_PTR(_Entry, (uint32_t)t.u1.AddressOfData);
					if (!pImportByName) break;

					pszFuncId = pImportByName->Name;
				}

				if (!Mapper_AddImportToModule(pModule, pszFuncId, cbIAT + (uintptr_t)(cbIndex * sizeof(unsigned long long)))) return FALSE;
			}
		}
		else
		{
			PIMAGE_THUNK_DATA32 pOFT = (PIMAGE_THUNK_DATA32)RVA_TO_PTR(_Entry, cbOFT);
			if (!pOFT) break;

			for (cbIndex = 0;; ++cbIndex)
			{
				IMAGE_THUNK_DATA32 t = pOFT[cbIndex];

				if (t.u1.AddressOfData == 0) break;

				memset(rgchNameBuffer, 0, sizeof(rgchNameBuffer));

				if (IMAGE_SNAP_BY_ORDINAL32(t.u1.Ordinal))
				{
					WORD wOrdinal = (WORD)IMAGE_ORDINAL32(t.u1.Ordinal);
					_snprintf_s(rgchNameBuffer, sizeof(rgchNameBuffer), _TRUNCATE, "#%u", (unsigned)wOrdinal);
					pszFuncId = rgchNameBuffer;
				}
				else
				{
					PIMAGE_IMPORT_BY_NAME pImportByName = (PIMAGE_IMPORT_BY_NAME)RVA_TO_PTR(_Entry, (uint32_t)t.u1.AddressOfData);
					if (!pImportByName) break;

					pszFuncId = pImportByName->Name;
				}
				if (!Mapper_AddImportToModule(pModule, pszFuncId, cbIAT + (uintptr_t)(cbIndex * sizeof(unsigned long)))) return FALSE;
			}
		}

		++pImportDescriptor;
	}

	return TRUE;
}

unsigned char* Mapper_Map( pe_mapped_binary_t* _Entry, uintptr_t _NewBase, pfnResolveImport_t _ResolveImportFun, size_t* _Size, void* _UserData )
{
	unsigned char* puchResult;
	size_t cbIndex;

	if (!_Entry || !_Entry->m_puchMappedBinary || !_Entry->m_cbSizeOfImage) return NULL;
	puchResult = (unsigned char*)malloc(_Entry->m_cbSizeOfImage);
	if (!puchResult) return NULL;
	memset(puchResult, 0, _Entry->m_cbSizeOfImage);
	memcpy(puchResult, _Entry->m_puchMappedBinary, _Entry->m_cbSizeOfImage);

	// apply relocs
	int64_t llDelta = (int64_t)_NewBase - (int64_t)_Entry->m_cbImageBase;
	if (llDelta)
	{
		for (cbIndex = 0; cbIndex < _Entry->m_cbRelocCount; ++cbIndex)
		{
			uintptr_t unRVA = _Entry->m_rgTheRelocs[cbIndex].m_cbRva;
			uint16_t wType = _Entry->m_rgTheRelocs[cbIndex].m_wType;

			switch (wType)
			{
			case IMAGE_REL_BASED_ABSOLUTE:
				break;
			case IMAGE_REL_BASED_HIGH:
			{
				uint16_t* pwTemp = (uint16_t*)(puchResult + unRVA);
				*pwTemp = Q_HIWORD(Q_MAKELONG(0, *pwTemp) + (llDelta & 0xFFFFFFFF));
			}
				break;
			case IMAGE_REL_BASED_LOW:
			{
				uint16_t* pwTemp = (uint16_t*)(puchResult + unRVA);
				*pwTemp = (uint16_t)((int64_t)(*pwTemp) + Q_LOWORD(llDelta & 0xFFFF));
			}
				break;
			case IMAGE_REL_BASED_HIGHLOW:
			{
				uint32_t* punTemp = (uint32_t*)(puchResult + unRVA);
				*punTemp = (uint32_t)((int64_t)(*punTemp) + llDelta);
			}
				break;
			case IMAGE_REL_BASED_DIR64:
			{
				uint64_t* pullTemp = (uint64_t*)(puchResult + unRVA);
				*pullTemp = (uint64_t)((int64_t)(*pullTemp) + llDelta);
			}
				break;
			case IMAGE_REL_BASED_HIGHADJ:
			case IMAGE_REL_BASED_MIPS_JMPADDR:
			default:
			{
				fprintf(stderr, "%s: unknown/unsupported relocation type: %u\n", __func__, (unsigned)wType);
			}
				break;
			}
		}
	}

	// Patch IAT
	for (cbIndex = 0; cbIndex < _Entry->m_cbModuleCount; ++cbIndex)
	{
		CModuleImports* pModule = &_Entry->m_rgTheModules[cbIndex];
		size_t cbIndex2;

		for (cbIndex2 = 0; cbIndex2 < pModule->m_cbCount; ++cbIndex2) {
			CImportEntry* pImportEntry = &pModule->m_rgEntries[cbIndex2];
			uintptr_t ullResult = 0;

			if (!_ResolveImportFun(pModule->m_pszModName, pImportEntry->m_pszFunctionName, &ullResult, _UserData)) {
				fprintf(stderr, "%s: Unresolved import: %s!%s\n", __func__, pModule->m_pszModName, pImportEntry->m_pszFunctionName);
				free(puchResult);
				return NULL;
			}
			if ((uint64_t)pImportEntry->m_ullIatRva + (_Entry->m_fIs64BitImage ? 8u : 4u) > _Entry->m_cbSizeOfImage) continue;
			if (_Entry->m_fIs64BitImage)
			{
				*(uint64_t*)(puchResult + pImportEntry->m_ullIatRva) = ullResult;
			}
			else
			{
				*(uint32_t*)(puchResult + pImportEntry->m_ullIatRva) = (uint32_t)ullResult;
			}
		}
	}

	// erase the pe header
	memset(puchResult, 0, 4096);

	if (_Size) *_Size = _Entry->m_cbSizeOfImage;

	return puchResult;
}