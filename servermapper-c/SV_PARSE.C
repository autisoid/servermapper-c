// sv_parse.c -- parsing client messages here (C2S)

#include "common.h"
#include "server.h"
#include "functional_lite_rng.h"

#define MAKE_MESSAGE(_Fun, _MessageId) { _Fun, #_MessageId, _MessageId }

c2s_msg_t g_rgMessages[] =
{
	MAKE_MESSAGE(SV_ProcessHelloMessage, c2s_hello),
	MAKE_MESSAGE(SV_ProcessWasTransactionSucessful, c2s_wastransactionsuccessful),
	MAKE_MESSAGE(SV_ProcessConfirmTransaction, c2s_confirmtransaction),
	MAKE_MESSAGE(SV_ProcessUnencryptedKeyExchangeSequenceAct, c2s_kex_seqact),
	MAKE_MESSAGE(SV_ProcessKeyExchangePrimeNumberAct, c2s_kex_primenumact),
	MAKE_MESSAGE(SV_ProcessKexPublicKeyAct, c2s_kex_publickeyact),
	MAKE_MESSAGE(SV_ProcessMungedPacket, c2s_mungedpacket),
	MAKE_MESSAGE(SV_ProcessEncryptedPacket, c2s_encryptedpacket),
	MAKE_MESSAGE(SV_ParseEchoMessage, c2s_echo),
	MAKE_MESSAGE(SV_ProcessAuthorizeMessage, c2s_authorize),
	MAKE_MESSAGE(SV_ProcessGetLoaderDataMessage, c2s_getloaderdata),
	MAKE_MESSAGE(SV_ProcessImportMessage, c2s_import),
	MAKE_MESSAGE(SV_ProcessManualMapRqMessage, c2s_manualmap),
	MAKE_MESSAGE(SV_ProcessKeepAliveMessage, c2s_keepalive),
	NULL
};

c2s_msg_t* SV_FindClientMessageInTheTable( int _MessageId )
{
	size_t cbIndex;
	c2s_msg_t* pMessage;

	// basic pointer iteration can crash for some reason
	// why?
	for (cbIndex = 0; cbIndex < Q_ARRAYSIZE(g_rgMessages); cbIndex++)
	{
		pMessage = &g_rgMessages[cbIndex];

		if (pMessage->m_nMessageId == _MessageId)
			return pMessage;
	}

	return NULL;
}

/*
===============
SV_HandleClient

Ran in a separate thread each time a client connects.
Responsible for allocing client_t for each client, as well as processing the Connectionless Packet.
Rejects the connection if the very first packet isn't the Connectionless Packet.
Otherwise, runs SV_ParseClientMessages for every data bit recvd.

TODO: Tidy up
===============
*/
threadres_t
#if defined(_WIN32) && !defined(_WIN64)
__stdcall // LPTHREAD_START_ROUTINE
#endif //_WIN32 and not _WIN64
SV_HandleClient( void* _ThreadArgument )
{
	sv_thread_t*		pThread;
	int					cNumReceived;
	size_t				cbLoopIdx = 0;
	char				rgchBuffer[MAX_PACKET_SIZE];
	sizebuf_t			sb;
	struct sockaddr_in	inaddr;
	socklen_t			nAddrLen = sizeof(inaddr);
	int					nPacketSize;
	int					cTotalRecvd = 0;

	pThread = (sv_thread_t*)_ThreadArgument;

	do
	{
		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&sb, 0, sizeof(sb));

		sb.m_nCurSize = 0;
		sb.m_pchBuffer = rgchBuffer;
		sb.m_nMaxSize = 4; // sizeof(long)

lblRetry:
		if (pThread->m_Client.m_bForceDropConnection)
			break;

		cNumReceived = NET_GetPacket(pThread->m_Client.m_hSocket, &sb); //NET_Receive(pThread->m_Client.m_hSocket, rgchBuffer, sizeof(rgchBuffer), 0);

		if (cNumReceived == -1337) // EWOULDBLOCK
		{
			cNumReceived = 1;
			Sys_Sleep(1);
			continue;
		}

		if (cNumReceived < 0)
		{
			fprintf(stderr, "%s: an error has occurred while we were peeking packets\n", __func__);
			break;
		}

		if (cNumReceived == 0)
		{
			fprintf(stderr, "%s: client disconnected! (%s:%u)\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
			break;
		}

		if (cNumReceived < 4)
		{
			sb.m_nMaxSize -= cNumReceived;
			sb.m_pchBuffer += cNumReceived;
			goto lblRetry;
		}
		sb.m_pchBuffer = rgchBuffer;
		sb.m_nMaxSize = 4; // only a long can be read

		nPacketSize = MSG_ReadLong(&sb);

		if (nPacketSize <= 0 || nPacketSize > MAX_PACKET_SIZE)
		{
			fprintf(stderr, "%s: somebody tried to trick the trickster: %d\n", __func__, nPacketSize);
			break;
		}

		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&sb, 0, sizeof(sb));

		sb.m_pchBuffer = rgchBuffer;
		sb.m_nMaxSize = nPacketSize;

		while (cTotalRecvd != nPacketSize)
		{
			if (g_fWasCtrlCPressed)
				break;
			if (pThread->m_Client.m_bForceDropConnection)
				break;

			cNumReceived = NET_GetPacket(pThread->m_Client.m_hSocket, &sb);

			if (cNumReceived == -1337) // EWOULDBLOCK
			{
				Sys_Sleep(1); // remove some overheadz
				continue;
			}
			else if (cNumReceived == 0)
			{
				break;
			}
			else if (cNumReceived < 0)
			{
				fprintf(stderr, "%s: an error has occurred while we were reading the frame\n", __func__);
				break;
			}

			sb.m_pchBuffer = rgchBuffer + cNumReceived;

			cTotalRecvd += cNumReceived;
		}

		if (g_fWasCtrlCPressed)
			break;

		sb.m_pchBuffer = rgchBuffer;
		cTotalRecvd = 0;

		if (cNumReceived > 0)
		{
			if (*(unsigned long*)sb.m_pchBuffer == -1)
			{
				if (!SV_ConnectionlessPacket(&pThread->m_Client, &sb))
				{
					fprintf(stderr, "%s: connectionless packet was wrong (%s:%u), dropping.\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
					break;
				}
				cbLoopIdx++;
				continue;
			}
			if (cbLoopIdx == 0)
			{
				fprintf(stderr, "%s: no connectionless packet received (%s:%u), dropping.\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
				break;
			}

			if (!SV_ParseClientMessages(&pThread->m_Client, &sb, 0, FALSE, FALSE))
			{
				fprintf(stderr, "%s: badread on client (%s:%u), dropping.\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
				break;
			}
		}
		else if (cNumReceived == 0)
		{
			fprintf(stderr, "%s: client disconnected! (%s:%u)\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
		}
		else
		{
			fprintf(stderr, "%s: recv failed (%s:%u)\n", __func__, pThread->m_Client.m_rgchIPAddress, pThread->m_Client.m_usRemotePort);
		}

		cbLoopIdx++;
	} while (!g_fWasCtrlCPressed && cNumReceived > 0);

	cNumReceived = NET_Shutdown(pThread->m_Client.m_hSocket, SD_SEND);
	if (cNumReceived == SOCKET_ERROR)
	{
		fprintf(stderr, "%s: shutdown failed!\n", __func__);
	}
	Sys_CloseSocket(pThread->m_Client.m_hSocket);

	SV_ClientDisconnected(pThread);

	// we're done
	pThread->m_bIsRunning = FALSE;

	return (threadres_t)NULL;
}

/*
===============
SV_ParseClientMessages

Read unencrypted messages from the data flow (_Client->m_hSocket)
===============
*/
boolean_t SV_ParseClientMessages( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel, boolean_t _IsEncrypted, boolean_t _IsMunged )
{
	int chMessage;
	c2s_msg_t* pMessage;

	if (_RecursionLevel > MAX_MSG_PARSE_RECURSION_LEVEL)
	{
		fprintf(stderr, "%s: reached max (is %d) recursion level (is %d)\n", __func__, MAX_MSG_PARSE_RECURSION_LEVEL, _RecursionLevel);

		return FALSE;
	}

	MSG_BeginReading(_Data);

	while (TRUE)
	{
		chMessage = MSG_ReadByte(_Data);

		if (_Data->m_bNetBadread || chMessage == -1)
		{
			// no more data available, break out of the loop
			break;
		}

		if (chMessage == MSG_END_MAGIC)
		{
			// just ignore the message ending and go to another message
			continue;
		}

		if (chMessage == MSG_BEGIN_MAGIC)
		{
			// all ok, now skip the magic and parse the message id
			chMessage = MSG_ReadByte(_Data);
		}
		else
		{
			fprintf(stderr, "%s: Invalid message beginning received: %d\n", __func__, chMessage);
			return FALSE;
		}

		if (chMessage > c2s_lastpacketid)
		{
			fprintf(stderr, "%s: Had message beginning, but the message id is over than last packet id. WTF? (%d)\n", __func__, chMessage);
			return FALSE;
		}
		
		pMessage = SV_FindClientMessageInTheTable(chMessage);
		if (!pMessage)
		{
			fprintf(stderr, "%s: Invalid message sent by client: %d\n", __func__, chMessage);
			return FALSE;
		}

		_Client->m_nCurrentMessageId = chMessage;
		_Client->m_fIsCurrentMessageEncrypted = _IsEncrypted;
		_Client->m_fIsCurrentMessageMunged = _IsMunged;

		_Data->m_nMaxSize -= 1; // so that the Parse function doesn't read MSG_END_MAGIC
		// TODO: Maybe preserve badread and readcount?
		if (!pMessage->m_pfnParse(_Client, _Data, _RecursionLevel))
		{
			fprintf(stderr, "%s: an error has occurred while we were parsing \"%s\" (%d) message sent by %s:%u client\n", __func__, pMessage->m_pszMessageName, pMessage->m_nMessageId, _Client->m_rgchIPAddress, _Client->m_usRemotePort);
			return FALSE;
		}
		_Data->m_nMaxSize += 1;
	}

	return TRUE;
}