// protocol.h -- network messaging, c2s and s2c packets

#ifndef PROTOCOL_H_GUARD
#define PROTOCOL_H_GUARD

// s2c packet numbers -- server to client
#define s2c_hello 1
#define s2c_wastransactionsuccessful 2 // [int] -- ask the client whether the packet we sent was received
#define s2c_confirmtransaction 3 // [int] -- confirm successful transaction of packet id N
#define s2c_confirmretransmission 4 // [int] -- confirm retransmission of packet id N

// K E Y  E X C H A N G E  (Diffie Hellman)
#define s2c_kex_primitiverootact 5 // [int] -- prime number act -- send the primitive root of the prime number we've received earlier
#define s2c_kex_publickeyact 6 // [int] -- public B key act -- send the server's public key to the client
#define s2c_disconnection 7

#define s2c_mungedpacket 8 // [int] -- munged packet len
#define s2c_encryptedpacket 9 // [int] -- encrypted packet len

#define s2c_missingcas 10 // [int] -- the client is missing this CAS flag required for the thing they want to do, let them know about this (doesn't let them continue the deal until they receive this CAS flag)

#define s2c_echo 11 // [string] -- the client will reply to this packet with the same text we sent

#define s2c_authorize 12 // [int] [string] uid greeting -- response to c2s_authorize if authorization succeeded

#define s2c_import 13 // [string] [string] [string] dll module funcid

#define s2c_basicldrdata 14 // [string] [int] [int] [int] dll size oep_rva img_base

#define s2c_manualmap 15

#define s2c_keepalive 16

#define s2c_endimports 17

#define s2c_lastpacketid 17

// c2s packet numbers -- client to server
#define c2s_hello 1
#define c2s_wastransactionsuccessful 2 // [int] -- ask the server whether the packet we sent was received
#define c2s_confirmtransaction 3 // [int] -- confirm successful transaction of packet id N
#define c2s_confirmretransmission 4 // [int] -- confirm retransmission of packet id N

// K E Y  E X C H A N G E  (Diffie Hellman)
#define c2s_kex_seqact 5 // [int] --  (random) sequence act -- send random sequence to the server and start encrypting data with it
#define c2s_kex_primenumact 6 // [int] -- prime number act -- send random prime number to the server and wait for primitive root in response
#define c2s_kex_publickeyact 7 // [int] -- public A key act -- send the client's public key to the server

#define c2s_mungedpacket 8 // [int] -- munged packet len
#define c2s_encryptedpacket 9 // [int] -- encrypted packet len

#define c2s_echo 10 // [string] -- the server will reply to this packet with the same text we sent

#define c2s_authorize 11 // [string] [string] [string] login password hwid -- ask the server if we're free to authorize

#define c2s_getloaderdata 12 // [string] dll name -- get imports for this dll

#define c2s_import 13 // [string] [string] [string] [uintptr_t] dll mod fun address

#define c2s_manualmap 14 // [string] [int] dll new_base -- manual map this dll for me

#define c2s_keepalive 15

#define c2s_lastpacketid 15

#define SAFE_PACKET_SIZE 896 // just in case. all packets must be less or equal in size than this
#define MAX_SAFE_PACKET_SIZE 1000 // leaving some room (24 bytes) for the encrypted/munged header in case if needed
#define MAX_PACKET_SIZE 1024 // make sure we're less than MTU. any packets greater in size than this will be dropped.

// all messages must start and end with a magic character
#define MSG_BEGIN_MAGIC '{'
#define MSG_END_MAGIC '}'

// ================= CONNECTIONLESS PACKET =================

#define A2A_START 'L' // Start connection
#define A2A_CHECK_VERSION 'i' // Compare client version to the server's one. The server will reject connection if it's different.

// =========================================================

#define A2A_HELLO_GREETING "xWhitey's AntiAutistLeak. Don't try :)"

#define MAX_SUCCESSFUL_TRANSACTION_ENTRIES 64
#define SUCCESSFUL_TRANSACTION_MASK (MAX_SUCCESSFUL_TRANSACTION_ENTRIES - 1)

#define MAX_BACKUP_STACK_DEPTH 16

#define INVALID_CONFIRM_TRANSACTION_ID (-1)

#define MANUAL_MAP_PART_SIZE (SAFE_PACKET_SIZE - 24) // one part size == SAFE_PACKET_SIZE minus the s2c_manualmap packet hdr
#define MAX_STRING_LENGTH 128

#define KEEP_ALIVE_TIMEOUT_TIME 2000 // millis

typedef struct heldback_packet_s
{
	char* m_pchPacketBuffer;
	int m_nPacketSz;
	int m_nPacketId;
	struct heldback_packet_s* m_pNext;
	struct heldback_packet_s* m_pPrev;
} heldback_packet_t;

typedef struct transactions_s
{
	heldback_packet_t* m_pHeldbackPacketsHead;
	heldback_packet_t* m_pHeldbackPacketsTail;
	int m_nCurrentHeldbackPacketId;
	boolean_t m_rgfSuccessfulTransaction[MAX_SUCCESSFUL_TRANSACTION_ENTRIES];
} transactions_t;

// _IntBufSz -- we have the second arg of every (with exceptions) MSG_Write function written as an int
// but the actual number passed there may have less bits
// so we pass the internal buffer size there, and the actual buffer size in _BufferSz
typedef boolean_t(*pfnBufferEncryptFunction_t)( void* _UserData, void* _Buffer, size_t _IntBufSz, size_t _BufferSz, boolean_t _IsSigned );

struct sizebuf_s
{
	int m_nMaxSize;
	int m_nCurSize;
	char* m_pchBuffer;

	boolean_t m_bNetBadread;
	int m_nNetReadCount;

	// ================= BACKUP =====================
	boolean_t m_rgbSavedNetBadread[MAX_BACKUP_STACK_DEPTH];
	int m_rgnSavedNetReadCount[MAX_BACKUP_STACK_DEPTH];
	int m_nCurrentSavedNetReadCountStackOff;
	int m_nCurrentSavedNetBadReadStackOff;

	// called in each MSG_Write function with proper args
	pfnBufferEncryptFunction_t m_rgpfnBufferEncrypt[MAX_BACKUP_STACK_DEPTH];
	void* m_rgpBufferEncryptFunctionUserData[MAX_BACKUP_STACK_DEPTH]; // user pointer
	int m_nCurrentSavedNetEncryptStackOff;

	// called in each MSG_Read function with proper args
	pfnBufferEncryptFunction_t m_rgpfnBufferDecrypt[MAX_BACKUP_STACK_DEPTH];
	void* m_rgpBufferDecryptFunctionUserData[MAX_BACKUP_STACK_DEPTH];
	int m_nCurrentSavedNetDecryptStackOff;

	// MSG_ReadString
	char m_rgchReadStringBuffer[MAX_STRING_LENGTH];
};

_EXTERN_C_BEGIN

//
// net_chan.c
//
void MSG_WriteByte( struct sizebuf_s* _Buffer, unsigned int _Byte );
void MSG_WriteWord( struct sizebuf_s* _Buffer, unsigned int _Word );
void MSG_WriteLong( struct sizebuf_s* _Buffer, int _Long );

void MSG_WriteChar( struct sizebuf_s* _Buffer, int _Char );
void MSG_WriteShort( struct sizebuf_s* _Buffer, int _Short );

void MSG_WriteString( struct sizebuf_s* _Buffer, const char* _String );

void MSG_BeginReading( struct sizebuf_s* _Buffer );

int MSG_ReadByte( struct sizebuf_s* _Buffer );
int MSG_ReadWord( struct sizebuf_s* _Buffer );
int MSG_ReadLong( struct sizebuf_s* _Buffer );

int MSG_ReadChar( struct sizebuf_s* _Buffer );
int MSG_ReadShort( struct sizebuf_s* _Buffer );

char* MSG_ReadString( struct sizebuf_s* _Buffer );

void MSG_BeginWriting( struct sizebuf_s* _Buffer );
void MSG_EndWriting( struct sizebuf_s* _Buffer );

void MSG_AskTransaction( struct sizebuf_s* _Buffer, boolean_t _Server, int _PacketId );
void MSG_ConfirmTransaction( struct sizebuf_s* _Buffer, boolean_t _Server, int _PacketId, boolean_t _State );

void MSG_SaveReadcount( struct sizebuf_s* _Buffer );
void MSG_RestoreReadcount( struct sizebuf_s* _Buffer );
void MSG_PreserveBadread( struct sizebuf_s* _Buffer );
void MSG_RestoreBadread( struct sizebuf_s* _Buffer );

void MSG_AppendToEnd( struct sizebuf_s* _Src, struct sizebuf_s* _Dst );

void MSG_PrepareForEncryption( struct sizebuf_s* _Buffer, pfnBufferEncryptFunction_t _Fun, /* _In_opt_ */ void* _UserData );
void MSG_PrepareForDecryption( struct sizebuf_s* _Buffer, pfnBufferEncryptFunction_t _Fun, /* _In_opt_ */ void* _UserData );
void MSG_EndEncryption( struct sizebuf_s* _Buffer );
void MSG_EndDecryption( struct sizebuf_s* _Buffer );
void MSG_EndEncryptionDecryption( struct sizebuf_s* _Buffer );

_EXTERN_C_END

#endif //PROTOCOL_H_GUARD