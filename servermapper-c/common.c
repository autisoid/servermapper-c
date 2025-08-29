// common.cpp -- commonly used functions

#include "common.h"

const unsigned char g_rguchMungifyTable1[] =
{
	0x7A, 0x64, 0x05, 0xF1,
	0x1B, 0x9B, 0xA0, 0xB5,
	0xCA, 0xED, 0x61, 0x0D,
	0x4A, 0xDF, 0x8E, 0xC7
};

const unsigned char g_rguchMungifyTable2[] =
{
	0x05, 0x61, 0x7A, 0xED,
	0x1B, 0xCA, 0x0D, 0x9B,
	0x4A, 0xF1, 0x64, 0xC7,
	0xB5, 0x8E, 0xDF, 0xA0
};

unsigned char g_rguchMungifyTable3[] =
{
	0x20, 0x07, 0x13, 0x61,
	0x03, 0x45, 0x17, 0x72,
	0x0A, 0x2D, 0x48, 0x0C,
	0x4A, 0x12, 0xA9, 0xB5
};

_EXTERN_C_BEGIN

boolean_t g_fWasCtrlCPressed;

/*
===============
Sys_Error

Spits out a formatted error and quits.

Do NOT call this if we're running SUCCESSFULLY (i.e. processing clients already)
because we do NOT want downtime.

Use fprintf(stderr, ...) instead!
===============
*/
void Sys_Error( const char* _Format, ... )
{
	static boolean_t	s_bReentry = FALSE;
	static char			s_rgchMessage[1024];
	va_list				va;

	memset(s_rgchMessage, 0, sizeof(s_rgchMessage));

	if (s_bReentry)
	{
		va_start(va, _Format);
		snprintf(s_rgchMessage, Q_ARRAYSIZE(s_rgchMessage), "%s: reentry\n", __func__);
		va_end(va);

		fprintf(stderr, s_rgchMessage);

#ifdef _WIN32
		MessageBoxA(NULL, s_rgchMessage, "Fatal Error", MB_ICONERROR);
#endif //_WIN32

		exit(EXIT_FAILURE);

		return;
	}

	va_start(va, _Format);
	vsnprintf(s_rgchMessage, Q_ARRAYSIZE(s_rgchMessage), _Format, va);
	va_end(va);

	fprintf(stderr, "%s: %s", __func__, s_rgchMessage);

#ifdef _WIN32
	MessageBoxA(NULL, s_rgchMessage, "Fatal Error", MB_ICONERROR);
#endif //_WIN32

	exit(EXIT_FAILURE);
}

/*
===============
Sys_InetNtoa

inet_ntoa implementation
===============
*/
char* Sys_InetNtoa( struct in_addr _Addr )
{
	// 255.255.255.255
	static char rgchBuffer[4 * sizeof("123")];
	unsigned char* puchTrickyTrick = (unsigned char*)(&_Addr);

	snprintf(rgchBuffer, Q_ARRAYSIZE(rgchBuffer), "%d.%d.%d.%d",
		puchTrickyTrick[0] & 0xFF, //cap at 255
		puchTrickyTrick[1] & 0xFF,
		puchTrickyTrick[2] & 0xFF,
		puchTrickyTrick[3] & 0xFF);

	return rgchBuffer;
}

/*
===============
COM_Munge3

Simple anti-proxy/anti-wireshark obfuscation technique with the only one requirement - _Seq
===============
*/
void COM_Munge3( unsigned char* _Data, int _Len, int _Seq )
{
	int i;
	int mungelen;
	int c;
	int* pc;
	unsigned char* p;
	int j;

	mungelen = _Len & ~3;
	mungelen /= 4;

	for (i = 0; i < mungelen; i++)
	{
		pc = (int*)&_Data[i * 4];
		c = *pc;
		c ^= ~_Seq;
		//c = LongSwap(c);

		p = (unsigned char*)&c;
		for (j = 0; j < 4; j++)
		{
			*p++ ^= (0xa5 | (j << j) | j | g_rguchMungifyTable3[(i + j) & 0x0f]);
		}

		c ^= _Seq;
		*pc = c;
	}
}

/*
===============
COM_UnMunge3
===============
*/
void COM_UnMunge3( unsigned char* _Data, int _Len, int _Seq )
{
	int i;
	int mungelen;
	int c;
	int* pc;
	unsigned char* p;
	int j;

	mungelen = _Len & ~3;
	mungelen /= 4;

	for (i = 0; i < mungelen; i++)
	{
		pc = (int*)&_Data[i * 4];
		c = *pc;
		c ^= _Seq;

		p = (unsigned char*)&c;
		for (j = 0; j < 4; j++)
		{
			*p++ ^= (0xa5 | (j << j) | j | g_rguchMungifyTable3[(i + j) & 0x0f]);
		}

		//c = LongSwap(c);
		c ^= ~_Seq;
		*pc = c;
	}
}

/*
===============
COM_HoldbackPacket

Hold back _PacketData with _PacketId after it was sent,
so later we can do retransmission
if the packet wasn't delivered for some reason
===============
*/
void COM_HoldbackPacket( transactions_t* _Transactions, char* _PacketData, int _PacketSize, int _PacketId )
{
	heldback_packet_t* pPacket = (heldback_packet_t*)malloc(sizeof(heldback_packet_t));
	if (!pPacket)
	{
		Sys_Error("%s: failure allocating %d bytes for heldback_packet_t struc", __func__, sizeof(heldback_packet_t));
		return;
	}
	memset(pPacket, 0, sizeof(heldback_packet_t));
	pPacket->m_pchPacketBuffer = (char*)malloc(_PacketSize);
	if (!pPacket->m_pchPacketBuffer)
	{
		Sys_Error("%s: failure allocating %d bytes for m_pchPacketBuffer", __func__, _PacketSize);
		return;
	}
	pPacket->m_nPacketSz = _PacketSize;
	pPacket->m_nPacketId = _PacketId;
	memcpy(pPacket->m_pchPacketBuffer, _PacketData, _PacketSize);

	pPacket->m_pPrev = _Transactions->m_pHeldbackPacketsTail;
	pPacket->m_pNext = NULL;

	if (_Transactions->m_pHeldbackPacketsTail)
	{
		_Transactions->m_pHeldbackPacketsTail->m_pNext = pPacket;
	}
	else
	{
		_Transactions->m_pHeldbackPacketsHead = pPacket;
	}
	_Transactions->m_pHeldbackPacketsTail = pPacket;
}

/*
===============
COM_SuccessfulTransaction

We received a response from the client/server that _PacketId was successfully transmitted
Now free the entry with this packet id so we don't waste memory.
===============
*/
int COM_SuccessfulTransaction( transactions_t* _Transactions, int _PacketId )
{
	int nResultingMessageId = 0;
	heldback_packet_t* pCurrent = _Transactions->m_pHeldbackPacketsHead;
	heldback_packet_t* pPrev = NULL;
	heldback_packet_t* pNext = NULL;

	while (pCurrent)
	{
		if (pCurrent->m_nPacketId == _PacketId)
		{
			if (pCurrent->m_nPacketSz > 1 && pCurrent->m_pchPacketBuffer)
			{
				nResultingMessageId = (int)(Q_byte)pCurrent->m_pchPacketBuffer[1];
			}

			// Unlink NOW
			pPrev = pCurrent->m_pPrev;
			pNext = pCurrent->m_pNext;
			if (pPrev)
			{
				pPrev->m_pNext = pNext;
			}
			else
			{
				_Transactions->m_pHeldbackPacketsHead = pNext;
			}

			if (pNext)
			{
				pNext->m_pPrev = pPrev;
			}
			else
			{
				_Transactions->m_pHeldbackPacketsTail = pPrev;
			}

			free(pCurrent->m_pchPacketBuffer);
			free(pCurrent);

			break;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return nResultingMessageId;
}

/*
===============
COM_SuccessfullyTransmitted

Mark packet with _PacketId that it was successfully transmitted
(like client -> server, so the server will call this function on its side)
===============
*/
void COM_SuccessfullyTransmitted( transactions_t* _Transactions, int _PacketId )
{
	int nIndex;

	_PacketId = (Q_byte)(_PacketId & SUCCESSFUL_TRANSACTION_MASK);

	// reset upon hitting every 16th entry
	if (_PacketId > SUCCESSFUL_TRANSACTION_MASK)
	{
		fprintf(stdout, "%s: hit max (%d max, current %d), flushing all entries to prevent false acknowledgment\n", __func__, SUCCESSFUL_TRANSACTION_MASK, _PacketId);
		for (nIndex = 0; nIndex < MAX_SUCCESSFUL_TRANSACTION_ENTRIES; nIndex++)
		{
			_Transactions->m_rgfSuccessfulTransaction[nIndex] = FALSE;
		}
	}

	_Transactions->m_rgfSuccessfulTransaction[_PacketId] = TRUE;
}

/*
===============
COM_IsSuccessfullyTransmitted
===============
*/
boolean_t COM_IsSuccessfullyTransmitted( transactions_t* _Transactions, int _PacketId )
{
	return _Transactions->m_rgfSuccessfulTransaction[(Q_byte)(_PacketId & SUCCESSFUL_TRANSACTION_MASK)];
}

/*
===============
COM_IsPrime

Returns TRUE/FALSE for _Number respectively telling if it's a prime number
===============
*/
boolean_t COM_IsPrime( int _Number )
{
	int nIndex;

	if (_Number <= 1)
	{
		return FALSE;
	}

	if (_Number <= 3)
	{
		return TRUE;
	}

	if (_Number % 2 == 0 || _Number % 3 == 0)
	{
		return FALSE;
	}

	for (nIndex = 5; nIndex * nIndex <= _Number; nIndex = nIndex + 6)
	{
		if (_Number % nIndex == 0 || _Number % (nIndex + 2) == 0)
		{
			return FALSE;
		}
	}

	return TRUE;
}

/*
===============
COM_PowMod
===============
*/
int COM_PowMod( int _Base, unsigned int _Power, int _Mod )
{
	int iResult = 1;

	_Base = _Base % _Mod;

	while (_Power > 0)
	{
		if (_Power & 1 /* oddity */)
			iResult = (iResult * _Base) % _Mod;

		_Base = (_Base * _Base) % _Mod;
		_Power >>= 1; // rshift by one a.k.a. division by two
	}

	return iResult;
}

/*
===============
Q_rsqrt

xWhitey -- replaced the magic number from 0x5F3759DF to 0x5F375A86 for more accuracy, read more info at wiki. search for "Fast inverse square root"
===============
*/
float COM_ReverseSquareRoot( float _Number )
{
	static float	flThreeHalfs = 1.5f;
	long			nTrickyTrick; // could have been a union
	float			flHalf, flResult;

	flHalf = _Number * 0.5f;
	flResult = _Number;
	nTrickyTrick = *(long*)&flResult;					// evil floating point bit level hacking
	nTrickyTrick = 0x5F375A86 - (nTrickyTrick >> 1);	// what the fuck?
	flResult  = *(float*)&nTrickyTrick;
	flResult = flResult * (flThreeHalfs - (flHalf * flResult * flResult));	// 1st iteration
	flResult = flResult * (flThreeHalfs - (flHalf * flResult * flResult));	// 2nd iteration, this can be removed
	flResult = flResult * (flThreeHalfs - (flHalf * flResult * flResult));	// 3rd iteration, this can be removed

	return flResult;
}

/*
===============
COM_SquareRoot

Our own implementation of sqrt independent of the CRT.
===============
*/
float COM_SquareRoot( float _Number )
{
	return (1.f / COM_ReverseSquareRoot(_Number));
}

// shhh...
#define ENSURE_CAP()																\
        do																			\
		{																			\
            if (nCurrentArrayIdx == cbCap)											\
			{																		\
                size_t cbNewCap = cbCap ? cbCap * 2 : 4;							\
                int* pTemp = (int*)realloc(pResult, cbNewCap * sizeof(*pResult));	\
                if (!pTemp) { free(pResult); return FALSE; }						\
                pResult = pTemp;													\
                cbCap = cbNewCap;													\
            }																		\
        } while (0)


/*
===============
COM_FindPrimeFactors

Unexposed. Returns an array of ints containing all prime factors of _Number
===============
*/
static boolean_t COM_FindPrimeFactors( int _Number, int** _OutFactors, size_t* _OutOptCount )
{
	int* pResult = NULL;
	size_t nCurrentArrayIdx = 0;
	size_t cbCap = 0;
	long long llNumber = _Number, llIndex;

	if (!_OutFactors) return FALSE;

	*_OutFactors = NULL;
	if (_OutOptCount)
		*_OutOptCount = 0;

	if (!_Number) return FALSE;

	if (llNumber < 0)
	{
		ENSURE_CAP();
		pResult[nCurrentArrayIdx++] = -1;
		llNumber = -llNumber;
	}

	while (llNumber % 2 == 0)
	{
		ENSURE_CAP();
		pResult[nCurrentArrayIdx++] = 2;
		llNumber >>= 1;
	}

	for (llIndex = 3; llIndex <= llNumber / llIndex; llIndex += 2)
	{
		while (llNumber % llIndex == 0)
		{
			ENSURE_CAP();
			pResult[nCurrentArrayIdx++] = (int)llIndex;
			llNumber /= llIndex;
		}
	}

	if (llNumber > 1)
	{
		ENSURE_CAP();
		pResult[nCurrentArrayIdx++] = (int)llNumber;
	}

	*_OutFactors = pResult;
	if (_OutOptCount)
		*_OutOptCount = nCurrentArrayIdx;

	return TRUE;
}

/*
===============
COM_FindPrimitiveRoot

Find primitive root for _Number
===============
*/
int COM_FindPrimitiveRoot( int _Number)
{
	int* pnPrimeFactors = NULL, iPhi = _Number - 1, nIndex;
	size_t cbCount = 0, cbPrimeIterIndex;

	if (!COM_IsPrime(_Number))
	{
		return -1;
	}

	if (!COM_FindPrimeFactors(iPhi, &pnPrimeFactors, &cbCount))
	{
		return -1;
	}

	for (nIndex = 2; nIndex <= iPhi; nIndex++)
	{
		boolean_t fFlag = FALSE;
		for (cbPrimeIterIndex = 0; cbPrimeIterIndex < cbCount; cbPrimeIterIndex++)
		{
			if (COM_PowMod(nIndex, iPhi / pnPrimeFactors[cbPrimeIterIndex], _Number) == 1)
			{
				fFlag = TRUE;
				break;
			}
		}

		if (!fFlag)
		{
			free(pnPrimeFactors);
			return nIndex;
		}
	}

	free(pnPrimeFactors);

	return -1;
}

/*
===============
COM_BasicXorEncryptDecrypt

Basic xor encryption/decryption function
TODO: Replace with a better cipher
===============
*/
boolean_t COM_BasicXorEncryptDecrypt( void* _UserData, void* _Buffer, size_t _IntBufSz, size_t _BufferSz, boolean_t _IsSigned )
{
	char* puchBuffer = (char*)_Buffer;
	size_t cbIndex;
	int iKey;

	if (!_UserData)
		return FALSE;

	iKey = *(int*)_UserData;

	for (cbIndex = 0; cbIndex < _BufferSz; cbIndex++)
	{
		if (cbIndex == 0)
		{
			puchBuffer[cbIndex] ^= (iKey & 0xFF);
		}
		else
		{
			puchBuffer[cbIndex] ^= ((cbIndex % iKey) & 0xFF);
		}
	}

	return TRUE;
}

/*
===============
COM_CtrlCHandler

Sets appropriate flag when Ctrl-C was pressed.
When the flag is TRUE, the SV_Frame loop will break and SV_Shutdown function will be called.
===============
*/
void COM_CtrlCHandler( int _Signal )
{
	g_fWasCtrlCPressed = TRUE;
}

/*
===============
COM_Init
===============
*/
void COM_Init( void )
{
	g_fWasCtrlCPressed = FALSE;
	signal(SIGINT, COM_CtrlCHandler);
}

/*
===============
COM_StringDuplicate

strdup
===============
*/
char* COM_StringDuplicate( const char* _String )
{
	size_t cbLength = strlen(_String);
	char* pResult = (char*)malloc(cbLength + 1);

	if (!pResult)
	{
		Sys_Error("%s: out of memory\n", __func__);
		return NULL;
	}

	memset(pResult, 0, cbLength + 1);
	memmove(pResult, _String, cbLength);

	return pResult;
}

_EXTERN_C_END