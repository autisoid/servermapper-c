// sv_main.c -- main loop for server

#include "common.h"
#include "server.h"
#include "authorization.h"
#include "functional_lite_rng.h"
#include "mapper.h"

volatile sv_thread_t* g_pThreadHead;
volatile sv_thread_t* g_pThreadTail;

connection_t* g_pConnectionsHead;
connection_t* g_pConnectionsTail;

/*
===============
SV_Init

Bootstraps the TCP socketserver at _Port and starts listening for incoming connections.
===============
*/
void SV_Init( int _Port )
{
	struct sockaddr_in	address;
	socket_t			hSocket;
	socklen_t			addrlen;
	int					bOpt = TRUE;

	if (!AUTH_Init())
	{
		fprintf(stderr, "%s: failed to initialize the authorization module, exiting...\n", __func__);
		return;
	}
	if (!Mapper_LoadUpDllsFromThisFile(DLL_LIST_FILE))
	{
		fprintf(stderr, "%s: failed to initialize the mapper module, exiting...\n", __func__);
		return;
	}

	g_pThreadHead = g_pThreadTail = NULL;
	g_pConnectionsHead = g_pConnectionsTail = NULL;

	addrlen = sizeof(address);

	//hSocket = NET_Socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	hSocket = NET_Socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

	if (hSocket == 0)
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: hSocket is zero\n", __func__);
	}

	// make it reusable
	if (NET_SetSockOption(hSocket, SOL_SOCKET, SO_REUSEADDR, &bOpt, sizeof(bOpt)))
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: setsockopt failed\n", __func__);
	}

	// makt it non-blocking
	if (Sys_IOCTLSocket(hSocket, FIONBIO, &bOpt))
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: Sys_IOCTLSocket failed\n", __func__);
	}

	address.sin_family = AF_INET;
	address.sin_addr.s_addr = INADDR_ANY;
	address.sin_port = NET_HostShortToNetShort(_Port);

	if (NET_Bind(hSocket, (struct sockaddr*)&address, addrlen) < 0)
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: bind failed\n", __func__);
	}

	if (NET_Listen(hSocket, SOMAXCONN) < 0)
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: listen failed\n", __func__);
	}

	RNG_Init(malloc, free);
	RNG_FeedRandWithTime(time(NULL));

	fprintf(stdout, "successfully started server on %d port, now serving the clients...\n", _Port);

	while (!g_fWasCtrlCPressed)
	{
		Sys_Frame();
		SV_Frame(hSocket);
	}

	SV_Shutdown(hSocket);
}

/*
===============
SV_Shutdown

Called once Ctrl-C signal was caught.
===============
*/
void SV_Shutdown( socket_t _Socket )
{
	boolean_t				fOnceFlag = TRUE;
	volatile sv_thread_t*	pCurrentThread = NULL;
	volatile sv_thread_t*	pNextThread = NULL;
	connection_t*			pCurrentConnection = g_pConnectionsHead;
	connection_t*			pNextConnection;

	fprintf(stdout, "%s: shutting down\n", __func__);

	for (pCurrentThread = g_pThreadHead; pCurrentThread != NULL;)
	{
		if (pCurrentThread->m_bIsRunning)
		{
			if (fOnceFlag)
			{
				fprintf(stdout, "%s: waiting for threads to exit\n", __func__);
				fOnceFlag = FALSE;
			}

			continue;
		}

		pNextThread = pCurrentThread->m_pNext;
		free((void*)pCurrentThread);
		pCurrentThread = pNextThread;
	}
	// read SV_RemoveConnection comments for more info on this
	while (pCurrentConnection)
	{
		pNextConnection = pCurrentConnection->m_pNext;
		free(pCurrentConnection);
		pCurrentConnection = pNextConnection;
	}

	Sys_CloseSocket(_Socket);

	RNG_Destroy();
	AUTH_Shutdown();
	Mapper_FreeAllEntries();
	Sys_Shutdown();

	Sys_DoWindowsSocketCleanup();
}

/*
===============
SV_Frame

Called each frame. Processes new connections
===============
*/
void SV_Frame( socket_t _Socket )
{
	sv_thread_t*	pThread;
	socklen_t		addrlen = sizeof(struct sockaddr_in);

	//SV_CheckTimeouts(); // in frame begin

	pThread = (sv_thread_t*)malloc(sizeof(sv_thread_t)); //malloc and NOT store in the stack because stack data is different between THREADs
	if (!pThread)
	{
		Sys_DoWindowsSocketCleanup();
		fprintf(stderr, "%s: failure allocating memory for new client\n", __func__); // make Sys_Error?
		return; //shut up compiler about "DEREFERENCING NULL POINTER BLA BLA BLA"
	}
	memset(pThread, 0, sizeof(sv_thread_t));

	if ((pThread->m_Client.m_hSocket = NET_Accept(_Socket, (struct sockaddr*)&pThread->m_Client.m_Address, &addrlen)) == INVALID_SOCKET)
	{
		if (Sys_GetSocketError() == Q_EWOULDBLOCK)
		{
			free(pThread);
			Sys_Sleep(1); // remove some overhead
			return;
		}

		fprintf(stderr, "%s: call to accept failed!\n", __func__);
		free(pThread);
		return;
	}

	strncpy(pThread->m_Client.m_rgchIPAddress, Sys_InetNtoa(pThread->m_Client.m_Address.sin_addr), sizeof(pThread->m_Client.m_rgchIPAddress) - 1);
	pThread->m_Client.m_rgchIPAddress[sizeof(pThread->m_Client.m_rgchIPAddress) - 1] = '\0';
	pThread->m_Client.m_usRemotePort = NET_NetShortToHostShort(pThread->m_Client.m_Address.sin_port);

	if (!SV_AddConnection(pThread->m_Client.m_Address.sin_addr, pThread->m_Client.m_usRemotePort))
	{
		fprintf(stdout, "%s: connection from %s:%d was rejected (SV_AddConnection returned FALSE)\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
		free(pThread);
		return;
	}

	pThread->m_bIsRunning = TRUE;
	pThread->m_Client.m_afAcknowledgmentState = cas_none;
	pThread->m_Client.m_nNextKeepAliveSendTime = UINT_MAX;
	pThread->m_Client.m_nLastKeepAliveRecvTime = UINT_MAX;

	pThread->m_pPrev = g_pThreadTail;
	pThread->m_pNext = NULL;

	if (g_pThreadTail)
	{
		g_pThreadTail->m_pNext = pThread;
	}
	else
	{
		g_pThreadHead = pThread;
	}
	g_pThreadTail = pThread;

	fprintf(stdout, "%s: new client connected! IP: %s, port: %d\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);

#ifdef _WIN32
	CreateThread(NULL, 0, SV_HandleClient, pThread, 0, NULL);
#elif defined(__linux__) //!_WIN32 and defined(__linux__)
	pthread_t tid;
	pthread_create(&tid, NULL, SV_HandleClient, pThread);
	pthread_detach(tid);
#endif //_WIN32
}

/*
===============
SV_ClearTransactions

Frees the memory alloced for heldback_packet_t packs inside the _Client's m_Transactions structure.
===============
*/
void SV_ClearTransactions( client_t* _Client )
{
	transactions_t*		pTransactions = &_Client->m_Transactions;
	heldback_packet_t*	pPacket = pTransactions->m_pHeldbackPacketsHead;
	heldback_packet_t*	pNext;

	while (pPacket)
	{
		pNext = pPacket->m_pNext;

		if (pPacket->m_pchPacketBuffer)
			free(pPacket->m_pchPacketBuffer);
		free(pPacket);

		pPacket = pNext;
	}
}

/*
===============
SV_GetMissingCASForClient

If the client is missing some client_acknowledgment_state_t in their m_afAcknowledgmentState
We'll tell which exactly.
(needed for s2c_encryptedpacket)
===============
*/
int SV_GetMissingCASForClient( client_t* _Client )
{
	switch (_Client->m_afAcknowledgmentState)
	{
	case cas_none:
		return (cas_ready & ~(cas_none));
		break;
	case cas_has_prime_number:
		return (cas_has_primitive_root | cas_has_public_key);
		break;
	case cas_has_primitive_root:
		return cas_has_public_key;
		break;
	default:
		return 0;
	}
}

/*
===============
SV_Send

A wrapper for SV_SendEx which passes FALSE for both _Force parms.

Read SV_SendEx documentation for more information.
===============
*/
boolean_t SV_Send( client_t* _Client, struct sizebuf_s* _Buffer, int _ConfirmTransactionPacketId )
{
	return SV_SendEx(_Client, _Buffer, _ConfirmTransactionPacketId, FALSE, FALSE);
}

/*
===============
SV_SendEx

Send _Buffer to _Client->m_hSocket and apply munge/encryption automatically if needed.
Warns if the packet size is greater than SAFE_PACKET_SIZE.
Refuses to send if the size is greater than MAX_SAFE_PACKET_SIZE and encryption/munge is needed.
Refuses to send at all if the size is greater than MAX_PACKET_SIZE.

Specify _ConfirmTransactionPacketId if you want me to automatically send an s2c_confirmtransaction packet
If not - specify INVALID_CONFIRM_TRANSACTION_ID.
===============
*/
boolean_t SV_SendEx( client_t* _Client, struct sizebuf_s* _Buffer, int _ConfirmTransactionPacketId, boolean_t _ForceEncrypt, boolean_t _ForceMunge )
{
	boolean_t	bEncrypt, bMunge;
	int			cbSent;
	char		rgchEncryptedBuffer[MAX_SAFE_PACKET_SIZE];
	char		rgchMungedBuffer[MAX_SAFE_PACKET_SIZE];
	sizebuf_t	encrypted_sb;
	sizebuf_t	munged_sb;
	sizebuf_t*	pToCopy = _Buffer;
	int			nBackupSize;
	char		rgchSendBuffer[MAX_PACKET_SIZE];
	sizebuf_t	send_sb;

	// not using || operator here because the compiler will cock otherwise
	bEncrypt = _ForceEncrypt ? TRUE : _Client->m_fIsCurrentMessageEncrypted;
	bMunge = _ForceMunge ? TRUE : _Client->m_fIsCurrentMessageMunged;

	if (_Buffer->m_nCurSize > MAX_PACKET_SIZE)
	{
		fprintf(stderr, "%s: _Buffer->m_nCurSize (%d) is greater than MAX_PACKET_SIZE (%d)\n", __func__, _Buffer->m_nCurSize, MAX_PACKET_SIZE);

		return FALSE;
	}

	if (_Buffer->m_nCurSize > SAFE_PACKET_SIZE)
	{
		fprintf(stdout, "%s: warning: _Buffer->m_nCurSize (%d) is greater than SAFE_PACKET_SIZE (%d)\n", __func__, _Buffer->m_nCurSize, SAFE_PACKET_SIZE);
	}

	if (_Buffer->m_nCurSize > MAX_SAFE_PACKET_SIZE && (bEncrypt || bMunge))
	{
		fprintf(stderr, "%s: cannot encrypt/munge _Buffer since its size (%d) exceeds MAX_SAFE_PACKET_SIZE (%d)\n", __func__, _Buffer->m_nCurSize, MAX_SAFE_PACKET_SIZE);

		return FALSE;
	}

	if (bEncrypt)
	{
		memset(rgchEncryptedBuffer, 0, sizeof(rgchEncryptedBuffer));
		memset(&encrypted_sb, 0, sizeof(encrypted_sb));

		encrypted_sb.m_nMaxSize = sizeof(rgchEncryptedBuffer);
		encrypted_sb.m_pchBuffer = rgchEncryptedBuffer;

		MSG_BeginWriting(&encrypted_sb);
			MSG_WriteByte(&encrypted_sb, s2c_encryptedpacket);
			MSG_WriteLong(&encrypted_sb, pToCopy->m_nCurSize);
			// now copy over _Buffer to our buffer but with encryption
			MSG_PrepareForEncryption(&encrypted_sb, COM_BasicXorEncryptDecrypt, &_Client->m_nSecretKey);
				MSG_AppendToEnd(pToCopy, &encrypted_sb);
			MSG_EndEncryptionDecryption(&encrypted_sb);
		MSG_EndWriting(&encrypted_sb);

		pToCopy = &encrypted_sb;
	}

	if (bMunge)
	{
		memset(rgchMungedBuffer, 0, sizeof(rgchMungedBuffer));
		memset(&munged_sb, 0, sizeof(munged_sb));

		munged_sb.m_nMaxSize = sizeof(rgchMungedBuffer);
		munged_sb.m_pchBuffer = rgchMungedBuffer;

		MSG_BeginWriting(&munged_sb);
			MSG_WriteByte(&munged_sb, s2c_mungedpacket);
			MSG_WriteLong(&munged_sb, pToCopy->m_nCurSize);
			nBackupSize = munged_sb.m_nCurSize;
			MSG_AppendToEnd(pToCopy, &munged_sb);
			COM_Munge3((unsigned char*)&munged_sb.m_pchBuffer[nBackupSize], pToCopy->m_nCurSize, _Client->m_nRandomSequence);
		MSG_EndWriting(&munged_sb);

		pToCopy = &munged_sb;
	}

	memset(&rgchSendBuffer, 0, sizeof(rgchSendBuffer));
	memset(&send_sb, 0, sizeof(send_sb));

	send_sb.m_pchBuffer = rgchSendBuffer;
	send_sb.m_nMaxSize = sizeof(rgchSendBuffer);

	MSG_WriteLong(&send_sb, pToCopy->m_nCurSize);
	MSG_AppendToEnd(pToCopy, &send_sb);

	// now send it
	cbSent = NET_FullSend(_Client->m_hSocket, send_sb.m_pchBuffer, send_sb.m_nCurSize, 0);
	if (cbSent == SOCKET_ERROR)
	{
		//fprintf(stderr, "%s: send failed\n", __func__);
		return FALSE; // let the function who called us tell that send failed
	}
	if (cbSent != send_sb.m_nCurSize)
	{
		fprintf(stderr, "%s: cbSent (%d) isn't equal to send_sb.m_nCurSize (%d)\n", __func__, cbSent, send_sb.m_nCurSize);
	}

	// also send a confirmtransaction packet
	if (_ConfirmTransactionPacketId > INVALID_CONFIRM_TRANSACTION_ID)
	{
		char		rgchBuffer[32];
		sizebuf_t	confirm_transaction_sb;

		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&confirm_transaction_sb, 0, sizeof(confirm_transaction_sb));

		confirm_transaction_sb.m_nMaxSize = sizeof(rgchBuffer);
		confirm_transaction_sb.m_pchBuffer = rgchBuffer;

		MSG_BeginWriting(&confirm_transaction_sb);
			MSG_AskTransaction(&confirm_transaction_sb, TRUE, _ConfirmTransactionPacketId);
		MSG_EndWriting(&confirm_transaction_sb);

		pToCopy = &confirm_transaction_sb;

		if (bEncrypt)
		{
			memset(rgchEncryptedBuffer, 0, sizeof(rgchEncryptedBuffer));
			memset(&encrypted_sb, 0, sizeof(encrypted_sb));

			encrypted_sb.m_nMaxSize = sizeof(rgchEncryptedBuffer);
			encrypted_sb.m_pchBuffer = rgchEncryptedBuffer;

			MSG_BeginWriting(&encrypted_sb);
				MSG_WriteByte(&encrypted_sb, s2c_encryptedpacket);
				MSG_WriteLong(&encrypted_sb, pToCopy->m_nCurSize);
				// now copy over _Buffer to our buffer but with encryption
				MSG_PrepareForEncryption(&encrypted_sb, COM_BasicXorEncryptDecrypt, &_Client->m_nSecretKey);
					MSG_AppendToEnd(pToCopy, &encrypted_sb);
				MSG_EndEncryptionDecryption(&encrypted_sb);
			MSG_EndWriting(&encrypted_sb);

			pToCopy = &encrypted_sb;
		}

		if (bMunge)
		{
			memset(rgchMungedBuffer, 0, sizeof(rgchMungedBuffer));
			memset(&munged_sb, 0, sizeof(munged_sb));

			munged_sb.m_nMaxSize = sizeof(rgchMungedBuffer);
			munged_sb.m_pchBuffer = rgchMungedBuffer;

			MSG_BeginWriting(&munged_sb);
				MSG_WriteByte(&munged_sb, s2c_mungedpacket);
				MSG_WriteLong(&munged_sb, pToCopy->m_nCurSize);
				nBackupSize = munged_sb.m_nCurSize;
				MSG_AppendToEnd(pToCopy, &munged_sb);
				COM_Munge3((unsigned char*)&munged_sb.m_pchBuffer[nBackupSize], pToCopy->m_nCurSize, _Client->m_nRandomSequence);
			MSG_EndWriting(&munged_sb);

			pToCopy = &munged_sb;
		}

		memset(&rgchSendBuffer, 0, sizeof(rgchSendBuffer));
		memset(&send_sb, 0, sizeof(send_sb));

		send_sb.m_pchBuffer = rgchSendBuffer;
		send_sb.m_nMaxSize = sizeof(rgchSendBuffer);

		MSG_WriteLong(&send_sb, pToCopy->m_nCurSize);
		MSG_AppendToEnd(pToCopy, &send_sb);

		// now send it
		cbSent = NET_FullSend(_Client->m_hSocket, send_sb.m_pchBuffer, send_sb.m_nCurSize, 0);
		if (cbSent == SOCKET_ERROR)
		{
			//fprintf(stderr, "%s: send failed\n", __func__);
			return FALSE; // let the function who called us tell that send failed
		}
		if (cbSent != send_sb.m_nCurSize)
		{
			fprintf(stderr, "%s: cbSent (%d) isn't equal to send_sb.m_nCurSize (%d)\n", __func__, cbSent, send_sb.m_nCurSize);
		}
	}

	return TRUE;
}

/*
===============
SV_CountConnectionsFromThisIPAddr
===============
*/
int SV_CountConnectionsFromThisIPAddr( struct in_addr _Address )
{
	connection_t*	pCurrent = g_pConnectionsHead;
	size_t			cbCount = 0;

	while (pCurrent)
	{
		if (pCurrent->m_dwIPAddress == _Address.s_addr)
		{
			cbCount++;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return cbCount;
}

/*
===============
SV_AddConnection

Adds new connection from _Address
Rejects if connection count from _Address is greater than or equal to MAX_CONNECTIONS_FROM_SINGLE_IP
===============
*/
boolean_t SV_AddConnection( struct in_addr _Address, unsigned short _RemotePort )
{
	connection_t* pNew;

	if (SV_CountConnectionsFromThisIPAddr(_Address) >= MAX_CONNECTIONS_FROM_SINGLE_IP)
	{
		return FALSE;
	}

	pNew = (connection_t*)malloc(sizeof(connection_t));
	if (!pNew)
	{
		return FALSE;
	}
	memset(pNew, 0, sizeof(connection_t));

	pNew->m_dwIPAddress = _Address.s_addr;
	pNew->m_wRemotePort = _RemotePort;

	pNew->m_pPrev = g_pConnectionsTail;
	pNew->m_pNext = NULL;

	if (g_pConnectionsTail)
	{
		g_pConnectionsTail->m_pNext = pNew;
	}
	else
	{
		g_pConnectionsHead = pNew;
	}
	g_pConnectionsTail = pNew;

	return TRUE;
}

/*
===============
SV_RemoveConnection
===============
*/
void SV_RemoveConnection( struct in_addr _Address, unsigned short _RemotePort )
{
	connection_t* pCurrent = g_pConnectionsHead;
	connection_t* pPrev;
	connection_t* pNext;

	// SV_Shutdown will do the work for us
	// Since we call this in SV_ClientDisconnected (which is being called in a separate thread)
	// Race conditioning WILL appear when shutting the server down AND IT WILL FUCKING CRASH US
	// (though only if at least one client is connected and we're shutting down)
	if (g_fWasCtrlCPressed)
		return;

	while (pCurrent)
	{
		if (pCurrent->m_dwIPAddress == _Address.s_addr && pCurrent->m_wRemotePort == _RemotePort)
		{
			// Unlink NOW
			pPrev = pCurrent->m_pPrev;
			pNext = pCurrent->m_pNext;
			if (pPrev)
			{
				pPrev->m_pNext = pNext;
			}
			else
			{
				g_pConnectionsHead = pNext;
			}

			if (pNext)
			{
				pNext->m_pPrev = pPrev;
			}
			else
			{
				g_pConnectionsTail = pPrev;
			}

			free(pCurrent);

			break;
		}

		pCurrent = pCurrent->m_pNext;
	}
}

/*
===============
SV_ClientDisconnected

This is like a callback: called every time a client is/has disconnected
===============
*/
void SV_ClientDisconnected( sv_thread_t* _ClientThread )
{
	client_t*				pClient = &_ClientThread->m_Client;
	volatile sv_thread_t*	pPrev;
	volatile sv_thread_t*	pNext;

	SV_ClearTransactions(pClient);
	SV_ClearWantedDlls(pClient);
	SV_RemoveConnection(pClient->m_Address.sin_addr, pClient->m_usRemotePort);

	// and now unlink this thread from the threads linked list
	pPrev = _ClientThread->m_pPrev;
	pNext = _ClientThread->m_pNext;
	if (pPrev)
	{
		pPrev->m_pNext = pNext;
	}
	else
	{
		g_pThreadHead = pNext;
	}

	if (pNext)
	{
		pNext->m_pPrev = pPrev;
	}
	else
	{
		g_pThreadTail = pPrev;
	}

	free(_ClientThread);
}

/*
===============
SV_ResolveImport
===============
*/
boolean_t SV_ResolveImport( const char* _ModuleName, const char* _Function, uintptr_t* _ResultAddress, void* _UserData )
{
	client_manual_map_request_t*	pRequest = (client_manual_map_request_t*)_UserData;
	client_t*						pClient = pRequest->m_pRequester;
	client_wanted_dll_t*			pWantedDll;
	client_module_t*				pWanted;
	client_import_t*				pImport;

	if (!pRequest || !pClient || !_ModuleName || !_Function || !_ResultAddress)
		return FALSE;

	pWantedDll = SV_FindWantedDll(pClient, pRequest->m_rgchDllName);
	if (!pWantedDll)
		return FALSE;

	pWanted = Mapper_FindModule(pWantedDll, _ModuleName);

	if (!pWanted)
		return FALSE;

	pImport = pWanted->m_pImportsHead;

	while (pImport)
	{
		if (!Q_strcasecmp(pImport->m_pszFunctionName, _Function))
		{
			*_ResultAddress = pImport->m_ullFunctionAddress;
			return TRUE;
		}

		pImport = pImport->m_pNext;
	}

	return FALSE;
}

/*
===============
SV_FindWantedDll

Finds _DllName in the _Client's wanted dlls linked list
===============
*/
client_wanted_dll_t* SV_FindWantedDll( client_t* _Client, const char* _DllName )
{
	client_wanted_dll_t* pCurrent = _Client->m_pWantedDllsHead;

	while (pCurrent)
	{
		if (!Q_strcasecmp(pCurrent->m_pszDllName, _DllName))
		{
			return pCurrent;
		}

		pCurrent = pCurrent->m_pNext;
	}

	return NULL;
}

/*
===============
SV_AddWantedDll

Adds _DllName to the _Client's wanted dlls linked list
===============
*/
client_wanted_dll_t* SV_AddWantedDll( client_t* _Client, const char* _DllName )
{
	client_wanted_dll_t* pResult = NULL;

	pResult = (client_wanted_dll_t*)malloc(sizeof(client_wanted_dll_t));
	if (!pResult)
	{
		fprintf(stderr, "%s: out of memory\n", __func__);
		return NULL;
	}
	memset(pResult, 0, sizeof(client_wanted_dll_t));
	pResult->m_pszDllName = COM_StringDuplicate(_DllName);

	if (!_Client->m_pWantedDllsHead)
	{
		_Client->m_pWantedDllsHead = _Client->m_pWantedDllsTail = pResult;
	}
	else
	{
		_Client->m_pWantedDllsTail->m_pNext = pResult;
		_Client->m_pWantedDllsTail = pResult;
	}

	return pResult;
}

/*
===============
SV_ClearWantedDlls
===============
*/
void SV_ClearWantedDlls( client_t* _Client )
{
	client_wanted_dll_t* pCurrent = _Client->m_pWantedDllsHead;
	client_wanted_dll_t* pNext;

	while (pCurrent)
	{
		pNext = pCurrent->m_pNext;

		Mapper_ClearModulesAndImports(pCurrent);
		if (pCurrent->m_pszDllName)
			free(pCurrent->m_pszDllName);
		free(pCurrent);

		pCurrent = pNext;
	}
}

/*
===============
SV_CheckTimeouts

Kicks the fuck out inactive and fake (emulator, not capable of challenging) clients
===============
*/
void SV_CheckTimeouts( void )
{
	volatile sv_thread_t*	pThread = g_pThreadHead;
	client_t*				pClient;
	char					rgchBuffer[SAFE_PACKET_SIZE];
	sizebuf_t				sb;
	unsigned int			unRandomAction;
	int						nRandomValue1, nRandomValue2;
	unsigned int			unNow;

	while (pThread)
	{
		pClient = (client_t*) &pThread->m_Client; // cast to remove volatile

		if (pClient->m_bForceDropConnection)
		{
			pThread = pThread->m_pNext;
			continue;
		}

		unNow = Sys_GetCurrentTimeInMillis();

		if (pClient->m_nNextKeepAliveSendTime != UINT_MAX && (int)(unNow - pClient->m_nNextKeepAliveSendTime) >= 0) // time to send?
		{
			memset(rgchBuffer, 0, sizeof(rgchBuffer));
			memset(&sb, 0, sizeof(sb));

			sb.m_pchBuffer = rgchBuffer;
			sb.m_nMaxSize = sizeof(rgchBuffer);

			unRandomAction = RNG_Rand(0, 3);
			SV_GenerateRandomMathProblemForThisClient(pClient, unRandomAction, &nRandomValue1, &nRandomValue2);

			MSG_BeginWriting(&sb);
				MSG_WriteByte(&sb, s2c_keepalive);
				MSG_WriteByte(&sb, unRandomAction);
				MSG_WriteLong(&sb, nRandomValue1);
				MSG_WriteLong(&sb, nRandomValue2);
			MSG_EndWriting(&sb);

			if (!SV_Send(pClient, &sb, INVALID_CONFIRM_TRANSACTION_ID)) // little cocksucker dropped the connection and so we
			{
				pClient->m_bForceDropConnection = TRUE;
				pThread = pThread->m_pNext;
				continue;
			}

			pClient->m_nNextKeepAliveSendTime = unNow + KEEP_ALIVE_TIMEOUT_TIME;
			pClient->m_cNumKeepAlivesSent++;
		}

		if (pClient->m_nLastKeepAliveRecvTime == UINT_MAX && pClient->m_cNumKeepAlivesSent > 2)
		{
			fprintf(stdout, "%s: dropping %s:%u\n", __func__, pClient->m_rgchIPAddress, pClient->m_usRemotePort);
			pClient->m_bForceDropConnection = TRUE;
		}
		else if ((int)(unNow - pClient->m_nLastKeepAliveRecvTime) > KEEP_ALIVE_TIMEOUT_TIME)
		{
			fprintf(stdout, "%s: dropping %s:%u\n", __func__, pClient->m_rgchIPAddress, pClient->m_usRemotePort);
			pClient->m_bForceDropConnection = TRUE;
		}

		pThread = pThread->m_pNext;
	}
}

/*
===============
SV_GenerateRandomMathProblemForThisClient

Generates a random math problem for _Client, where _Action can be ADD, SUB, IMUL, DIV
===============
*/
void SV_GenerateRandomMathProblemForThisClient( client_t* _Client, unsigned int _Action, int* _OutRandVal1, int* _OutRandVal2 )
{
	int nRandomValue1 = RNG_Rand(0, 1337);
	int nRandomValue2 = RNG_Rand(1, 1488);

	*_OutRandVal1 = nRandomValue1;
	*_OutRandVal2 = nRandomValue2;

	switch (_Action)
	{
	case 0: // add
	{
		_Client->m_nKeepAliveMathProblemAnswer = nRandomValue1 + nRandomValue2;
	}
		break;
	case 1: // sub
	{
		_Client->m_nKeepAliveMathProblemAnswer = nRandomValue1 - nRandomValue2;
	}
		break;
	case 2: // mul
	{
		_Client->m_nKeepAliveMathProblemAnswer = nRandomValue1 * nRandomValue2;
	}
		break;
	case 3: // div
	{
		_Client->m_nKeepAliveMathProblemAnswer = nRandomValue1 / nRandomValue2;
	}
		break;
	default:
	{
		fprintf(stderr, "%s: unknown _Action parm specified: %d\n", __func__, _Action);
	}
		break;
	}
}