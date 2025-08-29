// net_chan.c -- network channel (MSG_ functions)

#include "common.h"

#define CALL_ENCRYPT_BUF_FUN(_Buffer, ...) do { if (_Buffer->m_rgpfnBufferEncrypt[_Buffer->m_nCurrentSavedNetEncryptStackOff]) if (!_Buffer->m_rgpfnBufferEncrypt[_Buffer->m_nCurrentSavedNetEncryptStackOff](_Buffer->m_rgpBufferEncryptFunctionUserData[_Buffer->m_nCurrentSavedNetEncryptStackOff], __VA_ARGS__)) fprintf(stderr, "%s: encrypt function returned FALSE\n", __func__); } while (0)
#define CALL_DECRYPT_BUF_FUN(_Buffer, ...) do { if (_Buffer->m_rgpfnBufferDecrypt[_Buffer->m_nCurrentSavedNetDecryptStackOff]) if (!_Buffer->m_rgpfnBufferDecrypt[_Buffer->m_nCurrentSavedNetDecryptStackOff](_Buffer->m_rgpBufferDecryptFunctionUserData[_Buffer->m_nCurrentSavedNetDecryptStackOff], __VA_ARGS__)) fprintf(stderr, "%s: decrypt function returned FALSE\n", __func__); } while (0)

// helper wrappers -- operate on the current slice
#define ENCRYPT_SLICE(_Buffer, _IntSz, _BufSz, _Signed) CALL_ENCRYPT_BUF_FUN((_Buffer), &((_Buffer)->m_pchBuffer[(_Buffer)->m_nCurSize]), (_IntSz), (_BufSz), (_Signed))
#define DECRYPT_SLICE(_Buffer, _IntSz, _BufSz, _Signed) CALL_DECRYPT_BUF_FUN((_Buffer), &((_Buffer)->m_pchBuffer[(_Buffer)->m_nNetReadCount]), (_IntSz), (_BufSz), (_Signed))

_EXTERN_C_BEGIN

void MSG_WriteByte( struct sizebuf_s* _Buffer, unsigned int _Byte )
{
	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < 1)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %d bytes\n", __func__, 1);
		return;
	}

	_Buffer->m_pchBuffer[_Buffer->m_nCurSize] = (unsigned char) (_Byte & 0xFF); //cap at 255
	
    ENCRYPT_SLICE(_Buffer, sizeof(unsigned int), 1, FALSE);
	_Buffer->m_nCurSize += 1;
}

void MSG_WriteWord( struct sizebuf_s* _Buffer, unsigned int _Word )
{
	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < 2)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %d bytes\n", __func__, 2);
		return;
	}

	_Buffer->m_pchBuffer[_Buffer->m_nCurSize	] = (unsigned char)(_Word & 0xFF);
	_Buffer->m_pchBuffer[_Buffer->m_nCurSize + 1] = (unsigned char)((_Word >> 8) & 0xFF);

	ENCRYPT_SLICE(_Buffer, sizeof(unsigned int), 2, FALSE);
	_Buffer->m_nCurSize += 2;
}

void MSG_WriteLong( struct sizebuf_s* _Buffer, int _Long )
{
	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < 4)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %d bytes\n", __func__, 4);
		return;
	}

	_Buffer->m_pchBuffer[_Buffer->m_nCurSize	] = (unsigned char)(_Long & 0xFF);
	_Buffer->m_pchBuffer[_Buffer->m_nCurSize + 1] = (unsigned char)((_Long >> 8) & 0xFF);
	_Buffer->m_pchBuffer[_Buffer->m_nCurSize + 2] = (unsigned char)((_Long >> 16) & 0xFF);
	_Buffer->m_pchBuffer[_Buffer->m_nCurSize + 3] = (unsigned char)((_Long >> 24) & 0xFF);
	
	ENCRYPT_SLICE(_Buffer, sizeof(int), 4, TRUE);
	_Buffer->m_nCurSize += 4;
}

void MSG_WriteChar( struct sizebuf_s* _Buffer, int _Char )
{
	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < 1)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %d bytes\n", __func__, 1);
		return;
	}

	_Buffer->m_pchBuffer[_Buffer->m_nCurSize] = _Char;

	ENCRYPT_SLICE(_Buffer, sizeof(int), 1, TRUE);
	_Buffer->m_nCurSize += 1;
}

void MSG_WriteShort( struct sizebuf_s* _Buffer, int _Short )
{
	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < 2)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %d bytes\n", __func__, 2);
		return;
	}
	
    _Buffer->m_pchBuffer[_Buffer->m_nCurSize	] = (unsigned char)(_Short & 0xFF);
    _Buffer->m_pchBuffer[_Buffer->m_nCurSize + 1] = (unsigned char)((_Short >> 8) & 0xFF);

	ENCRYPT_SLICE(_Buffer, sizeof(int), 2, TRUE);
	_Buffer->m_nCurSize += 2;
}

void MSG_WriteString( struct sizebuf_s* _Buffer, const char* _String )
{
	size_t cbStringLen = strlen(_String) + 1;
	size_t cbIndex;

	if (cbStringLen > MAX_STRING_LENGTH)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because _String's length is larger than MAX_STRING_LENGTH\n", __func__);
		return;
	}

	if (_Buffer->m_nMaxSize - _Buffer->m_nCurSize < (int)cbStringLen)
	{
		fprintf(stderr, "%s: refusing to write data into _Buffer because it has not enough size to store %zd bytes\n", __func__, cbStringLen);
		return;
	}

	for (cbIndex = 0; cbIndex < cbStringLen; cbIndex++)
	{
#if 0
		CALL_ENCRYPT_BUF_FUN(_Buffer, (void*)_String, sizeof(char), sizeof(char), TRUE);

		*(char*) (&_Buffer->m_pchBuffer[_Buffer->m_nCurSize]) = *_String++;

		_Buffer->m_nCurSize += sizeof(char);
#else
		MSG_WriteChar(_Buffer, *_String++); // why would we handle the writing on our own? let MSG_WriteChar handle it for us lol
#endif
	}
}

void MSG_BeginReading( struct sizebuf_s* _Buffer )
{
	_Buffer->m_bNetBadread = FALSE;
	_Buffer->m_nNetReadCount = 0;
}

int MSG_ReadByte( struct sizebuf_s* _Buffer )
{
	int uchResult;

	if (!_Buffer)
	{
		//_Buffer->m_bNetBadread = TRUE; // this used to be a global variable smh...
		
		return -1;
	}

	if (_Buffer->m_nMaxSize < _Buffer->m_nNetReadCount + 1)
	{
		_Buffer->m_bNetBadread = TRUE;

		return -1;
	}

	DECRYPT_SLICE(_Buffer, sizeof(unsigned int), 1, FALSE);

	uchResult = (unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount];
	_Buffer->m_nNetReadCount++;

	return uchResult;
}

int MSG_ReadWord( struct sizebuf_s* _Buffer )
{
	unsigned short usResult;

	if (!_Buffer)
	{
		return -1;
	}

	if (_Buffer->m_nMaxSize < _Buffer->m_nNetReadCount + 2)
	{
		_Buffer->m_bNetBadread = TRUE;

		return -1;
	}

	DECRYPT_SLICE(_Buffer, sizeof(unsigned int), 2, FALSE);

	usResult = (unsigned short)((unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount] | ((unsigned short)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount + 1] << 8));
	_Buffer->m_nNetReadCount += 2;

	return (int)usResult;
}

int MSG_ReadLong( struct sizebuf_s* _Buffer )
{
	int lResult;

	if (!_Buffer)
	{
		return -1;
	}

	if (_Buffer->m_nMaxSize < _Buffer->m_nNetReadCount + 4)
	{
		_Buffer->m_bNetBadread = TRUE;

		return -1;
	}

	DECRYPT_SLICE(_Buffer, sizeof(int), 4, TRUE);

	lResult =	((int)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount]) |
				((int)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount + 1] << 8) |
				((int)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount + 2] << 16) |
				((int)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount + 3] << 24);
	_Buffer->m_nNetReadCount += 4;

	return lResult;
}

int MSG_ReadChar( struct sizebuf_s* _Buffer )
{
	char chResult;

	if (!_Buffer)
	{
		return -1;
	}

	if (_Buffer->m_nMaxSize < _Buffer->m_nNetReadCount + 1)
	{
		_Buffer->m_bNetBadread = TRUE;

		return -1;
	}

	DECRYPT_SLICE(_Buffer, sizeof(int), 1, TRUE);

	chResult = (char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount];
	_Buffer->m_nNetReadCount++;

	return (int)chResult;
}

int MSG_ReadShort( struct sizebuf_s* _Buffer )
{
	short sResult;

	if (!_Buffer)
	{
		return -1;
	}

	if (_Buffer->m_nMaxSize < _Buffer->m_nNetReadCount + 2)
	{
		_Buffer->m_bNetBadread = TRUE;

		return -1;
	}

	DECRYPT_SLICE(_Buffer, sizeof(int), 2, TRUE);

	sResult =	(short)((unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount] |
				((unsigned short)(unsigned char)_Buffer->m_pchBuffer[_Buffer->m_nNetReadCount + 1] << 8));
	_Buffer->m_nNetReadCount += 2;

	return (int)sResult;
}

char* MSG_ReadString( struct sizebuf_s* _Buffer )
{
	int nIndex, nChar;

	nIndex = 0;

	do
	{
		nChar = MSG_ReadChar(_Buffer);
		if ((nChar == -1 && _Buffer->m_bNetBadread) || nChar == 0)
			break;
		_Buffer->m_rgchReadStringBuffer[nIndex] = nChar;
		nIndex++;
	} while (nIndex < sizeof(_Buffer->m_rgchReadStringBuffer) - 1);

	_Buffer->m_rgchReadStringBuffer[nIndex] = '\0';

	return _Buffer->m_rgchReadStringBuffer;
}

void MSG_BeginWriting( struct sizebuf_s* _Buffer )
{
	MSG_WriteChar(_Buffer, MSG_BEGIN_MAGIC);
}

void MSG_EndWriting( struct sizebuf_s* _Buffer )
{
	MSG_WriteChar(_Buffer, MSG_END_MAGIC);
}

void MSG_AskTransaction( struct sizebuf_s* _Buffer, boolean_t _Server, int _PacketId )
{
	MSG_WriteByte(_Buffer, _Server ? s2c_wastransactionsuccessful : c2s_wastransactionsuccessful);
	MSG_WriteLong(_Buffer, _PacketId);
}

void MSG_ConfirmTransaction( struct sizebuf_s* _Buffer, boolean_t _Server, int _PacketId, boolean_t _State )
{
	MSG_WriteByte(_Buffer, _Server ? s2c_confirmtransaction : c2s_confirmtransaction);
	MSG_WriteByte(_Buffer, _State ? 1 : 0);
	MSG_WriteLong(_Buffer, _PacketId);
}

void MSG_SaveReadcount( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetReadCountStackOff >= MAX_BACKUP_STACK_DEPTH)
	{
		Sys_Error("%s: stack overflow", __func__);
		return;
	}
	_Buffer->m_rgnSavedNetReadCount[_Buffer->m_nCurrentSavedNetReadCountStackOff] = _Buffer->m_nNetReadCount;
	_Buffer->m_nCurrentSavedNetReadCountStackOff++;
}

void MSG_RestoreReadcount( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetReadCountStackOff <= 0)
	{
		Sys_Error("%s: stack underflow", __func__);
		return;
	}
	_Buffer->m_nNetReadCount = _Buffer->m_rgnSavedNetReadCount[_Buffer->m_nCurrentSavedNetReadCountStackOff];
	_Buffer->m_nCurrentSavedNetReadCountStackOff--;
}

void MSG_PreserveBadread( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetBadReadStackOff >= MAX_BACKUP_STACK_DEPTH)
	{
		Sys_Error("%s: stack overflow", __func__);
		return;
	}
	_Buffer->m_rgbSavedNetBadread[_Buffer->m_nCurrentSavedNetBadReadStackOff] = _Buffer->m_bNetBadread;
	_Buffer->m_nCurrentSavedNetBadReadStackOff++;
}

void MSG_RestoreBadread( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetBadReadStackOff <= 0)
	{
		Sys_Error("%s: stack underflow", __func__);
		return;
	}
	_Buffer->m_bNetBadread = _Buffer->m_rgbSavedNetBadread[_Buffer->m_nCurrentSavedNetBadReadStackOff];
	_Buffer->m_nCurrentSavedNetBadReadStackOff--;
}

void MSG_AppendToEnd( struct sizebuf_s* _Src, struct sizebuf_s* _Dst )
{
	int nIndex = 0;
	
	while (nIndex < _Src->m_nCurSize)
	{
		MSG_WriteChar(_Dst, _Src->m_pchBuffer[nIndex++]);
	}
}

void MSG_PrepareForEncryption( struct sizebuf_s* _Buffer, pfnBufferEncryptFunction_t _Fun, /* _In_opt_ */ void* _UserData )
{
	if (_Buffer->m_nCurrentSavedNetEncryptStackOff >= MAX_BACKUP_STACK_DEPTH)
	{
		Sys_Error("%s: stack overflow", __func__);
		return;
	}
	_Buffer->m_rgpfnBufferEncrypt[_Buffer->m_nCurrentSavedNetEncryptStackOff] = _Fun;
	_Buffer->m_rgpBufferEncryptFunctionUserData[_Buffer->m_nCurrentSavedNetEncryptStackOff] = _UserData;

	_Buffer->m_nCurrentSavedNetEncryptStackOff++;
}

void MSG_PrepareForDecryption( struct sizebuf_s* _Buffer, pfnBufferEncryptFunction_t _Fun, /* _In_opt_ */ void* _UserData )
{
	if (_Buffer->m_nCurrentSavedNetDecryptStackOff >= MAX_BACKUP_STACK_DEPTH)
	{
		Sys_Error("%s: stack overflow", __func__);
		return;
	}
	_Buffer->m_rgpfnBufferDecrypt[_Buffer->m_nCurrentSavedNetDecryptStackOff] = _Fun;
	_Buffer->m_rgpBufferDecryptFunctionUserData[_Buffer->m_nCurrentSavedNetDecryptStackOff] = _UserData;

	_Buffer->m_nCurrentSavedNetDecryptStackOff++;
}

void MSG_EndEncryption( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetEncryptStackOff <= 0)
	{
		Sys_Error("%s: stack underflow", __func__);
		return;
	}
	_Buffer->m_rgpfnBufferEncrypt[_Buffer->m_nCurrentSavedNetEncryptStackOff] = NULL;
	_Buffer->m_rgpBufferEncryptFunctionUserData[_Buffer->m_nCurrentSavedNetEncryptStackOff] = NULL;
	_Buffer->m_nCurrentSavedNetEncryptStackOff--;
}

void MSG_EndDecryption( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetDecryptStackOff <= 0)
	{
		Sys_Error("%s: stack underflow", __func__);
		return;
	}
	_Buffer->m_rgpfnBufferDecrypt[_Buffer->m_nCurrentSavedNetDecryptStackOff] = NULL;
	_Buffer->m_rgpBufferDecryptFunctionUserData[_Buffer->m_nCurrentSavedNetDecryptStackOff] = NULL;
	_Buffer->m_nCurrentSavedNetDecryptStackOff--;
}

void MSG_EndEncryptionDecryption( struct sizebuf_s* _Buffer )
{
	if (_Buffer->m_nCurrentSavedNetEncryptStackOff > 0)
		MSG_EndEncryption(_Buffer);
	if (_Buffer->m_nCurrentSavedNetDecryptStackOff > 0)
		MSG_EndDecryption(_Buffer);
}

_EXTERN_C_END