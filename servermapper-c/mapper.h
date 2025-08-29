// mapper.h -- the actual PE mapper

#ifdef MAPPER_H_RECURSE_GUARD
#error Recursive header files inclusion detected in mapper.h
#else //MAPPER_H_RECURSE_GUARD

#define MAPPER_H_RECURSE_GUARD

#ifndef MAPPER_H_GUARD
#define MAPPER_H_GUARD

#ifdef _MSC_VER
#pragma once
#endif //_MSC_VER

// TODO: Fix me
#define DISABLE_X64_SUPPORT 1

#define DLL_LIST_FILE "dlls.txt"

typedef struct CImportEntry
{
    char*		m_pszFunctionName;		// name or "#<ordinal>"
    uintptr_t	m_ullIatRva;			// where to patch
} CImportEntry, ImportEntry_c;

typedef struct CModuleImports
{
    char*			m_pszModName;	// dll name
	CImportEntry*	m_rgEntries;	//
    size_t			m_cbCount;
    size_t			m_cbCap;
} CModuleImports, ModuleImports_c;

#ifdef _MSC_VER
#pragma pack(push, 1)
#endif //_MSC_VER
typedef struct CRelocEntry
{
    uintptr_t		m_cbRva;
    uint16_t		m_wType; // HIGHLOW, DIR64, etc
} CRelocEntry, RelocEntry_c;

#ifdef _MSC_VER
#pragma pack(pop)
#endif //_MSC_VER

typedef boolean_t(*pfnResolveImport_t)( const char* _ModuleName, const char* _Function, uintptr_t* _ResultAddress, void* _UserData );

typedef struct pe_mapped_binary_s
{
	char*				m_pszFileName;	// must be freed
	FILE*				m_pTheFile;		// HANDLE to m_pszFileName on the drive
	unsigned char*		m_puchFileContents; // the contents of m_pTheFile

	//
	//	Contents of the OptionalHeader
	//
#if DISABLE_X64_SUPPORT
	uint32_t
#else //!DISABLE_X64_SUPPORT
	uint64_t
#endif //DISABLE_X64_SUPPORT
						m_cbSizeOfImage, m_cbImageBase, m_cbEntryPointRVA, m_cbSizeOfHeaders;

	//
	//	the mapped image
	//	must be freed!!!
	//
	unsigned char*		m_puchMappedBinary;

	boolean_t			m_fIs64BitImage;	// TRUE if this binary is 64-bit

	CModuleImports*		m_rgTheModules;		// the imports of this binary
	size_t				m_cbModuleCount;
	size_t				m_cbModuleCap;		// realloc capacity

	CRelocEntry*		m_rgTheRelocs;		// relocations of this binary
	size_t				m_cbRelocCount;
	size_t				m_cbRelocCap;		// realloc capacity
} pe_mapped_binary_t;

_EXTERN_C_BEGIN

pe_mapped_binary_t* Mapper_Init( const char* _FilePath );
boolean_t Mapper_SelfTestResolveImport( const char* _ModuleName, const char* _Function, uintptr_t* _ResultAddress, void* _UserData );
unsigned char* Mapper_Map( pe_mapped_binary_t* _Entry, uintptr_t _NewBase, pfnResolveImport_t _ResolveImportFun, size_t* _Size, void* _UserData );
void Mapper_Destroy( pe_mapped_binary_t* _Entry );

// pe_mapped_binary_list_t funcs
boolean_t Mapper_LoadUpDllsFromThisFile( const char* _FileName );
pe_mapped_binary_t* Mapper_FindThisEntryInLoadedDlls( const char* _FileName );
void Mapper_FreeAllEntries( void );

_EXTERN_C_END

#endif //MAPPER_H_GUARD

#undef MAPPER_H_RECURSE_GUARD
#endif //MAPPER_H_RECURSE_GUARD