// sv_parsefn.c -- all message parse functions are located here

#include "common.h"
#include "server.h"
#include "authorization.h"
#include "mapper.h"
#include "functional_lite_rng.h"

/*
===============
SV_ConnectionlessPacket

Parses the Connectionless Packet.
===============
*/
boolean_t SV_ConnectionlessPacket( client_t* _Client, struct sizebuf_s* _Buffer )
{
	char	rgchBuffer[128];
	char	chMessage;
	int		cbWritten, cbSent;

	MSG_BeginReading(_Buffer);
	(void)MSG_ReadLong(_Buffer); // 0xffffffff mark
	chMessage = MSG_ReadByte(_Buffer);
	switch (chMessage)
	{
	case A2A_START:
	{
		if (strcmp(MSG_ReadString(_Buffer), "connect") != 0)
		{
			fprintf(stderr, "%s: received A2A_START from %s:%u and connection almost succeeded, but no correct connect phrase was found... dropping.\n", __func__, 
				_Client->m_rgchIPAddress, _Client->m_usRemotePort);
			return FALSE;
		}

		memset(rgchBuffer, 0, sizeof(rgchBuffer));

		cbWritten = snprintf(rgchBuffer, sizeof(rgchBuffer) - 1, "%c%c%c%c", -1, -1, -1, -1);
		if (cbWritten <= 0)
			return FALSE;

		cbSent = NET_Send(_Client->m_hSocket, rgchBuffer, cbWritten, 0);
		if (cbSent == SOCKET_ERROR)
		{
			fprintf(stderr, "%s: send failed!\n", __func__);
			return FALSE;
		}

		//fprintf(stderr, "%s: received A2A_START from %s:%u, now reading other packets!\n", __func__, _Client->m_rgchIPAddress, _Client->m_usRemotePort);
		return TRUE;
	}
		break;
	default:
	{
		fprintf(stderr, "%s: received trash (%c or rather %d) from %s:%u, dropping.\n", __func__, chMessage, chMessage, _Client->m_rgchIPAddress, _Client->m_usRemotePort);
		return FALSE;
	}
		break;
	}

	return FALSE;
}

/*
===============
SV_ProcessHelloMessage

Processes c2s_hello message. Returns FALSE if the greeting doesn't match our metting. (will drop the connection)
===============
*/
boolean_t SV_ProcessHelloMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	unsigned char	rgchResponse[64];
	sizebuf_t		sb;

	char* pszGreeting = MSG_ReadString(_Data);
	
	if (strncmp(pszGreeting, A2A_HELLO_GREETING, sizeof(A2A_HELLO_GREETING) - 1) != 0) // not equal
	{
		return FALSE; // drop
	}

	memset(rgchResponse, 0, sizeof(rgchResponse));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = (char*)rgchResponse;
	sb.m_nMaxSize = sizeof(rgchResponse);

	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_hello);
		MSG_WriteString(&sb, A2A_HELLO_GREETING);
	MSG_EndWriting(&sb);

	if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
	{
		fprintf(stderr, "%s: send failed!\n", __func__);
		return FALSE;
	}

	_Client->m_nNextKeepAliveSendTime = Sys_GetCurrentTimeInMillis(); // send it NOW

	return TRUE;
}

/*
===============
SV_ProcessWasTransactionSucessful

Processes c2s_wastransactionsuccessful.
In this message, the client asks whether the packet sent with nPacketID was successfully delivered to us.
===============
*/
boolean_t SV_ProcessWasTransactionSucessful( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int			nPacketId = MSG_ReadLong(_Data);
	boolean_t	bWasSucessful = COM_IsSuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);
	char		rgchBuffer[32];
	sizebuf_t	sb;

	if (nPacketId <= INVALID_CONFIRM_TRANSACTION_ID)
	{
		return FALSE;
	}

	memset(rgchBuffer, 0, sizeof(rgchBuffer));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = rgchBuffer;
	sb.m_nMaxSize = sizeof(rgchBuffer);

	MSG_BeginWriting(&sb);
		MSG_ConfirmTransaction(&sb, TRUE, nPacketId, bWasSucessful);
	MSG_EndWriting(&sb);

	if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
	{
		fprintf(stderr, "%s: send failed!\n", __func__);
	}

	return TRUE;
}

/*
===============
SV_ProcessOnceKexRootActSent

This is right after the moment s2c_kex_primitiverootact message was sent and
we received a confirmation from the client
that it was actually delivered.

Here we send our public key (B)
===============
*/
void SV_ProcessOnceKexRootActSent( client_t* _Client )
{
	unsigned char rgchBuffer[32];
	sizebuf_t	sb;
	int			nPacketId = _Client->m_Transactions.m_nCurrentHeldbackPacketId++;
	int			iPublicB = COM_PowMod(_Client->m_nPrimitiveRoot, _Client->m_nPrivateKey, _Client->m_nPrimeNumber);

	memset(rgchBuffer, 0, sizeof(rgchBuffer));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = (char*)rgchBuffer;
	sb.m_nMaxSize = sizeof(rgchBuffer);

	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_kex_publickeyact);
		MSG_WriteLong(&sb, nPacketId);
		MSG_WriteLong(&sb, iPublicB);
	MSG_EndWriting(&sb);

	COM_HoldbackPacket(&_Client->m_Transactions, sb.m_pchBuffer, sb.m_nCurSize, nPacketId);

	// specifying TRUE for _ForceMunge
	// just in case
	if (!SV_SendEx(_Client, &sb, nPacketId, FALSE, TRUE))
	{
		fprintf(stderr, "%s: send failed\n", __func__);
	}
}

/*
===============
SV_ProcessConfirmTransaction

Processes c2s_confirmtransaction.
In this packet the client either says FALSE or TRUE for nPacketId.
If successful, we can know for sure that nMessageId was delivered (and maybe do something)
Otherwise, TODO: ask for retransmission
===============
*/
boolean_t SV_ProcessConfirmTransaction( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	boolean_t	bSucessful = (MSG_ReadByte(_Data) != 0);
	int			nPacketId = MSG_ReadLong(_Data), nMessageId;

	if (bSucessful)
	{
		nMessageId = COM_SuccessfulTransaction(&_Client->m_Transactions, nPacketId);
		switch (nMessageId)
		{
		case s2c_kex_primitiverootact:
		{
			_Client->m_afAcknowledgmentState |= cas_has_primitive_root;
			SV_ProcessOnceKexRootActSent(_Client);
		}
			break;
		default:
			break;
		}
	}
	else
	{
		COM_SuccessfulTransaction(&_Client->m_Transactions, nPacketId);
		// ^ remove when retransmission is implemented
	}

	return TRUE;
}

/*
===============
SV_ProcessUnencryptedKeyExchangeSequenceAct

Processes c2s_kex_seqact. This message is (probably) sent unencrypted (nor munged), hence the name.
In this message the client shares their nRandomSequence with us (needed for the Munge functions located in common.c)
===============
*/
boolean_t SV_ProcessUnencryptedKeyExchangeSequenceAct( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int nRandomSequence, nPacketId;

	nPacketId = MSG_ReadLong(_Data);
	nRandomSequence = MSG_ReadLong(_Data);

	_Client->m_nRandomSequence = nRandomSequence;
	_Client->m_afAcknowledgmentState |= cas_has_sequence_number;

	COM_SuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);

	return TRUE;
}

/*
===============
SV_ProcessKeyExchangePrimeNumberAct

K E Y  E X C H A N G E  (Diffie Hellman)

Processes c2s_kex_primenumact.
This is the first message being munge'd.
We calculate the primitive root and tell it to the client.
===============
*/
boolean_t SV_ProcessKeyExchangePrimeNumberAct( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	unsigned char	rgchBuffer[32];
	sizebuf_t		sb;
	int				nPacketId = MSG_ReadLong(_Data);

	COM_SuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);

	nPacketId = _Client->m_Transactions.m_nCurrentHeldbackPacketId++;

	_Client->m_nPrimeNumber = MSG_ReadLong(_Data);
	_Client->m_nPrimitiveRoot = COM_FindPrimitiveRoot(_Client->m_nPrimeNumber);
	_Client->m_nPrivateKey = RNG_Rand(1, 4);
	_Client->m_afAcknowledgmentState |= cas_has_prime_number;

	memset(rgchBuffer, 0, sizeof(rgchBuffer));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = (char*)rgchBuffer;
	sb.m_nMaxSize = sizeof(rgchBuffer);

	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_kex_primitiverootact);
		MSG_WriteLong(&sb, nPacketId);
		MSG_WriteLong(&sb, _Client->m_nPrimitiveRoot);
	MSG_EndWriting(&sb);

	COM_HoldbackPacket(&_Client->m_Transactions, sb.m_pchBuffer, sb.m_nCurSize, nPacketId);

	if (!SV_Send(_Client, &sb, nPacketId))
	{
		fprintf(stderr, "%s: send failed\n", __func__);
	}

	return TRUE;
}

/*
===============
SV_ProcessKexPublicKeyAct

c2s_kex_publickeyact -- client's public key (A)
===============
*/
boolean_t SV_ProcessKexPublicKeyAct( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int nPacketId = MSG_ReadLong(_Data);
	int nPublicA = MSG_ReadLong(_Data);

	COM_SuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);

	_Client->m_nSecretKey = COM_PowMod(nPublicA, _Client->m_nPrivateKey, _Client->m_nPrimeNumber);
	_Client->m_afAcknowledgmentState |= cas_has_public_key; // cas_ready!
	if (!(_Client->m_afAcknowledgmentState & cas_ready))
	{
		fprintf(stderr, "%s: how did we calculate the secret key and we're not cas_ready already? (%s:%u)\n", __func__, _Client->m_rgchIPAddress, _Client->m_usRemotePort);
	}
	else
	{
		//fprintf(stdout, "%s: woohoo\n", __func__);
	}

	return TRUE;
}

/*
===============
SV_ProcessMungedPacket

Handles c2s_mungedpacket. In order to handle it, the client must've shared their random sequence with us before.
In short and simple terms, this packet contains any other packet data but munge'd.
===============
*/
boolean_t SV_ProcessMungedPacket( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int				nEncryptedPacketLen;
	unsigned char*	puchPacketData;
	int				cbRead = 0;
	sizebuf_t		unmunged_sb;
	char			rgchBuffer[32];
	sizebuf_t		sb;

	if (!(_Client->m_afAcknowledgmentState & cas_has_sequence_number))
	{
		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&sb, 0, sizeof(sb));

		sb.m_pchBuffer = (char*)rgchBuffer;
		sb.m_nMaxSize = sizeof(rgchBuffer);
		MSG_BeginWriting(&sb);
			MSG_WriteByte(&sb, s2c_missingcas);
			MSG_WriteLong(&sb, cas_has_sequence_number);
		MSG_EndWriting(&sb);

		if (SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
		{
			fprintf(stderr, "%s: send failed!\n", __func__);
		}
		return FALSE;
	}

	nEncryptedPacketLen = MSG_ReadLong(_Data);

	if (nEncryptedPacketLen < 0 || nEncryptedPacketLen > MAX_PACKET_SIZE)
	{
		fprintf(stderr, "%s: somebody is either trying to trick the trickster or we've gotten trash data, 'cause I'm trying to malloc %d (cap is %d)\n", __func__, nEncryptedPacketLen, MAX_PACKET_SIZE);
		return FALSE;
	}

	puchPacketData = (unsigned char*)malloc(nEncryptedPacketLen);
	if (!puchPacketData)
	{
		fprintf(stderr, "%s: failed to malloc %d bytes\n", __func__, nEncryptedPacketLen);
		return FALSE;
	}

	while (cbRead < nEncryptedPacketLen)
	{
		puchPacketData[cbRead] = MSG_ReadByte(_Data);
		cbRead++;
	}

	memset(&unmunged_sb, 0, sizeof(unmunged_sb));

	unmunged_sb.m_nMaxSize = nEncryptedPacketLen;
	unmunged_sb.m_pchBuffer = (char*)puchPacketData;

	COM_UnMunge3(puchPacketData, nEncryptedPacketLen, _Client->m_nRandomSequence);

	if (!SV_ParseClientMessages(_Client, &unmunged_sb, _RecursionLevel + 1, _Client->m_fIsCurrentMessageEncrypted, TRUE))
	{
		fprintf(stderr, "%s: SV_ParseClientMessages failed (badread) on %d level deep\n", __func__, _RecursionLevel + 1);
		free(puchPacketData);
		return FALSE;
	}
	free(puchPacketData);

	return TRUE;
}

/*
===============
SV_ProcessEncryptedPacket

Handles c2s_encryptedpacket. In order to handle it, the client must've done a diffie hellman handshake with us before.
In short and simple terms, this packet contains any other packet data but encrypted.
===============
*/
boolean_t SV_ProcessEncryptedPacket( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int				nEncryptedPacketLen;
	unsigned char*	puchPacketData;
	int				cbRead = 0;
	sizebuf_t		unencrypted_sb;
	unsigned char	rgchBuffer[32];
	sizebuf_t		sb;
	int				afMissingCas;

	if (!(_Client->m_afAcknowledgmentState & cas_ready))
	{
		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&sb, 0, sizeof(sb));

		sb.m_pchBuffer = (char*)rgchBuffer;
		sb.m_nMaxSize = sizeof(rgchBuffer);

		afMissingCas = SV_GetMissingCASForClient(_Client);

		if (afMissingCas == 0)
		{
			fprintf(stderr, "%s: we don't have any missing CAS (%s:%u, current CAS: %d) but we're sending s2c_missingcas. What the hell?\n", __func__, _Client->m_rgchIPAddress, _Client->m_usRemotePort, _Client->m_afAcknowledgmentState);
		}

		MSG_BeginWriting(&sb);
			MSG_WriteByte(&sb, s2c_missingcas);
			MSG_WriteLong(&sb, afMissingCas);
		MSG_EndWriting(&sb);

		if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
		{
			fprintf(stderr, "%s: send failed\n", __func__);
		}

		return FALSE;
	}

	nEncryptedPacketLen = MSG_ReadLong(_Data);

	if (nEncryptedPacketLen < 0 || nEncryptedPacketLen > MAX_PACKET_SIZE)
	{
		fprintf(stderr, "%s: somebody is either trying to trick the trickster or we've gotten trash data, 'cause I'm trying to malloc %d (cap is %d)\n", __func__, nEncryptedPacketLen, MAX_PACKET_SIZE);
		return FALSE;
	}

	puchPacketData = (unsigned char*)malloc(nEncryptedPacketLen);
	if (!puchPacketData)
	{
		fprintf(stderr, "%s: failed to malloc %d bytes\n", __func__, nEncryptedPacketLen);
		return FALSE;
	}

	MSG_PrepareForDecryption(_Data, COM_BasicXorEncryptDecrypt, &_Client->m_nSecretKey);
		while (cbRead < nEncryptedPacketLen)
		{
			puchPacketData[cbRead] = MSG_ReadByte(_Data);
			cbRead++;
		}
	MSG_EndEncryptionDecryption(_Data);

	memset(&unencrypted_sb, 0, sizeof(unencrypted_sb));

	unencrypted_sb.m_nMaxSize = nEncryptedPacketLen;
	unencrypted_sb.m_pchBuffer = (char*)puchPacketData;

	if (!SV_ParseClientMessages(_Client, &unencrypted_sb, _RecursionLevel + 1, TRUE, _Client->m_fIsCurrentMessageMunged))
	{
		fprintf(stderr, "%s: SV_ParseClientMessages failed (badread) on %d level deep\n", __func__, _RecursionLevel + 1);
		free(puchPacketData);
		return FALSE;
	}

	free(puchPacketData);

	return TRUE;
}

/*
===============
SV_ParseEchoMessage
===============
*/
boolean_t SV_ParseEchoMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	unsigned char	rgchBuffer[32];
	sizebuf_t		sb;
	boolean_t		fLoop = MSG_ReadByte(_Data);
	const char*		pszMessage = MSG_ReadString(_Data);

	//fprintf(stdout, "%s: %s\n", __func__, pszMessage);

	if (!fLoop)
		return TRUE;

	// main packet
	{
		memset(rgchBuffer, 0, sizeof(rgchBuffer));
		memset(&sb, 0, sizeof(sb));

		sb.m_pchBuffer = (char*)rgchBuffer;
		sb.m_nMaxSize = sizeof(rgchBuffer);

		MSG_BeginWriting(&sb);
			MSG_WriteByte(&sb, s2c_echo);
			MSG_WriteByte(&sb, !fLoop); // no loop
			MSG_WriteString(&sb, pszMessage);
		MSG_EndWriting(&sb);

		if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
		{
			fprintf(stderr, "%s: send failed!\n", __func__);
		}
	}

	return TRUE;
}

/*
===============
SV_ProcessAuthorizeMessage

===============
*/
boolean_t SV_ProcessAuthorizeMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	const char*		pszString;
	auth_user_t*	pUser;
	char			rgchResponse[SAFE_PACKET_SIZE];
	sizebuf_t		sb;
	char			rgchDisconnectReason[256] = "Wrong username/password/HWID";

	memset(rgchResponse, 0, sizeof(rgchResponse));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = rgchResponse;
	sb.m_nMaxSize = sizeof(rgchResponse);

	pszString = MSG_ReadString(_Data); // Username
	pUser = AUTH_FindUser(pszString);
	if (!pUser)
	{
		goto lblDisconnect;
	}
	pszString = MSG_ReadString(_Data); // Password
	if (strcmp(pUser->m_rgchPassword, pszString) != 0) // not equal
	{
		goto lblDisconnect;
	}
	pszString = MSG_ReadString(_Data); // HWID
	if (strcmp(pUser->m_rgchHardwareId, pszString) != 0) // not equal
	{
		goto lblDisconnect;
	}
	if (pUser->m_rgchBanReason[0])
	{
		snprintf(rgchDisconnectReason, sizeof(rgchDisconnectReason), "You have been banned from the AAL Network. Reason: %s", pUser->m_rgchBanReason);

		goto lblDisconnect;
	}

	snprintf(rgchDisconnectReason, sizeof(rgchDisconnectReason), "Welcome back, %s", pUser->m_rgchUsername);

	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_authorize);
		MSG_WriteLong(&sb, pUser->m_nUserId);		// send uid
		MSG_WriteString(&sb, rgchDisconnectReason); // send greeting message as well
	MSG_EndWriting(&sb);

	fprintf(stdout, "%s: user \"%s\" (HWID: %s, IP: %s:%u) has authorized using \"%s\" as their password\n", __func__, pUser->m_rgchUsername, pUser->m_rgchHardwareId, _Client->m_rgchIPAddress, _Client->m_usRemotePort, pUser->m_rgchPassword);

	if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
	{
		fprintf(stderr, "%s: send failed\n", __func__);

		return FALSE;
	}
	_Client->m_pAuthUser = pUser;

	return TRUE;
lblDisconnect:
	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_disconnection);
		MSG_WriteString(&sb, rgchDisconnectReason);
	MSG_EndWriting(&sb);

	if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
	{
		fprintf(stderr, "%s: send failed\n", __func__);
	}

	return FALSE;
}

/*
===============
SV_ProcessGetLoaderDataMessage

Send all the needed imports for binary pszDllName to the client
===============
*/
boolean_t SV_ProcessGetLoaderDataMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	const char*				pszDllName = MSG_ReadString(_Data);
	pe_mapped_binary_t*		pBinary = Mapper_FindThisEntryInLoadedDlls(pszDllName);
	char					rgchResponse[SAFE_PACKET_SIZE];
	sizebuf_t				sb;
	size_t					cbIndex;
	int						nPacketId;

	if (!_Client->m_pAuthUser)
	{
		fprintf(stderr, "%s: either somebody is a smart ass or something really bad has happened because get loader data message was about to get processed whilst the user wasn't authorized yet\n", __func__);
		return FALSE;
	}

	if (!pBinary)
	{
		memset(rgchResponse, 0, sizeof(rgchResponse));
		memset(&sb, 0, sizeof(sb));

		sb.m_pchBuffer = rgchResponse;
		sb.m_nMaxSize = sizeof(rgchResponse);

		MSG_BeginWriting(&sb);
			MSG_WriteByte(&sb, s2c_disconnection);
			MSG_WriteString(&sb, "The specified DLL doesn't exist");
		MSG_EndWriting(&sb);

		if (!SV_Send(_Client, &sb, INVALID_CONFIRM_TRANSACTION_ID))
		{
			fprintf(stderr, "%s: send failed\n", __func__);
		}

		return FALSE;
	}

	for (cbIndex = 0; cbIndex < pBinary->m_cbModuleCount; ++cbIndex)
	{
		CModuleImports* pModule = &pBinary->m_rgTheModules[cbIndex];
		size_t cbIndex2;

		for (cbIndex2 = 0; cbIndex2 < pModule->m_cbCount; ++cbIndex2)
		{
			memset(rgchResponse, 0, sizeof(rgchResponse));
			memset(&sb, 0, sizeof(sb));

			sb.m_pchBuffer = rgchResponse;
			sb.m_nMaxSize = sizeof(rgchResponse);

			nPacketId = _Client->m_Transactions.m_nCurrentHeldbackPacketId++;

			MSG_BeginWriting(&sb);
				MSG_WriteByte(&sb, s2c_import);
				MSG_WriteLong(&sb, nPacketId);
				MSG_WriteString(&sb, pBinary->m_pszFileName);
				MSG_WriteString(&sb, pModule->m_pszModName);
				MSG_WriteString(&sb, pModule->m_rgEntries[cbIndex2].m_pszFunctionName);
			MSG_EndWriting(&sb);

			COM_HoldbackPacket(&_Client->m_Transactions, sb.m_pchBuffer, sb.m_nCurSize, nPacketId);

			if (!SV_Send(_Client, &sb, nPacketId))
			{
				fprintf(stderr, "%s: send failed\n", __func__);
				return FALSE;
			}
		}
	}

	memset(rgchResponse, 0, sizeof(rgchResponse));
	memset(&sb, 0, sizeof(sb));

	sb.m_pchBuffer = rgchResponse;
	sb.m_nMaxSize = sizeof(rgchResponse);

	nPacketId = _Client->m_Transactions.m_nCurrentHeldbackPacketId++;

	MSG_BeginWriting(&sb);
		MSG_WriteByte(&sb, s2c_basicldrdata);
		MSG_WriteLong(&sb, nPacketId);
		// TODO: add MSG_WriteLongLong, MSG_ReadLongLong for x64 support
		MSG_WriteString(&sb, pBinary->m_pszFileName);
		MSG_WriteLong(&sb, pBinary->m_cbSizeOfImage);
		MSG_WriteLong(&sb, pBinary->m_cbEntryPointRVA);
		MSG_WriteLong(&sb, pBinary->m_cbImageBase);
	MSG_EndWriting(&sb);

	COM_HoldbackPacket(&_Client->m_Transactions, sb.m_pchBuffer, sb.m_nCurSize, nPacketId);

	if (!SV_Send(_Client, &sb, nPacketId))
	{
		fprintf(stderr, "%s: send failed\n", __func__);
	}

	return TRUE;
}

/*
===============
SV_ProcessImportMessage

Adds the import given by the client to their imports linked list
===============
*/
boolean_t SV_ProcessImportMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int						nPacketId = MSG_ReadLong(_Data);
	const char*				pszString = MSG_ReadString(_Data); // dll name
	client_wanted_dll_t*	pWantedDll = SV_FindWantedDll(_Client, pszString);
	client_module_t*		pModule;
	uintptr_t				ullAddress;

	if (!_Client->m_pAuthUser)
	{
		fprintf(stderr, "%s: either somebody is a smart ass or something really bad has happened because import message was about to get processed whilst the user wasn't authorized yet\n", __func__);
		return FALSE;
	}

	if (!pWantedDll)
	{
		pWantedDll = SV_AddWantedDll(_Client, pszString);
	}

	if (!pWantedDll)
	{
		return FALSE;
	}

	pszString = MSG_ReadString(_Data); // module name
	pModule = Mapper_FindModule(pWantedDll, pszString);

	if (!pModule)
	{
		pModule = Mapper_AddModule(pWantedDll, pszString);
	}

	if (!pModule)
	{
		return FALSE;
	}
	pszString = MSG_ReadString(_Data); // func name
	ullAddress = MSG_ReadLong(_Data);

	COM_SuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);

	return Mapper_AddImport(pModule, pszString, ullAddress);
}

/*
===============
SV_ProcessManualMapRqMessage
===============
*/
boolean_t SV_ProcessManualMapRqMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int								nPacketId = MSG_ReadLong(_Data);
	const char*						pszString = MSG_ReadString(_Data); // dll name
	uintptr_t						ullNewBase = MSG_ReadLong(_Data);
	client_manual_map_request_t*	pRequest = (client_manual_map_request_t*)malloc(sizeof(client_manual_map_request_t));
	unsigned char*					pResult;
	size_t							cbResultSize;
	pe_mapped_binary_t*				pBinary = Mapper_FindThisEntryInLoadedDlls(pszString);
	char							rgchResponse[SAFE_PACKET_SIZE];
	sizebuf_t						sb;
	size_t							cbNumParts, cbPart, cbIndex = 0;
	const size_t					cbManualMapPacketHdrSz = 1 + 1 + (4 * 5) + (strlen(pszString) + 1) + 1; // MSG_BeginWriting + MSG_WriteByte + five MSG_WriteLong + dll name length (with the null terminator) + MSG_EndWriting
	const size_t					cbMaxChunk = (SAFE_PACKET_SIZE > cbManualMapPacketHdrSz) ? (SAFE_PACKET_SIZE - cbManualMapPacketHdrSz) : 0; // in case SAFE_PACKET_SIZE changes
	const size_t					cbPartSize = (MANUAL_MAP_PART_SIZE <= cbMaxChunk) ? MANUAL_MAP_PART_SIZE : cbMaxChunk;

#if 0
	if (_Client->m_fIsCurrentlyLoadingADll)
	{
		fprintf(stderr, "%s: client %s:%u (%s username) tried to pull out a dll whilst they were pulling out another dll already\n", __func__, _Client->m_rgchIPAddress, _Client->m_usRemotePort, _Client->m_pAuthUser->m_rgchUsername);
		return FALSE;
	}
#endif

	if (!pRequest || !pBinary || !cbPartSize)
	{
		return FALSE;
	}

	_Client->m_fIsCurrentlyLoadingADll = TRUE;

	memset(pRequest, 0, sizeof(client_manual_map_request_t));
	strncpy(pRequest->m_rgchDllName, pszString, sizeof(pRequest->m_rgchDllName) - 1);
	pRequest->m_rgchDllName[sizeof(pRequest->m_rgchDllName) - 1] = '\0';
	pRequest->m_pRequester = _Client;

	pResult = Mapper_Map(pBinary, ullNewBase, SV_ResolveImport, &cbResultSize, pRequest);
	free(pRequest);

	if (!pResult)
	{
		_Client->m_fIsCurrentlyLoadingADll = FALSE;
		return FALSE;
	}

#if 0
	for (cbIndex = 0; cbIndex < cbResultSize; cbIndex++)
	{
		fprintf(stdout, "%x", pResult[cbIndex]);
	}
	fprintf(stdout, "\n");
#endif

	COM_SuccessfullyTransmitted(&_Client->m_Transactions, nPacketId);

	cbNumParts = (cbResultSize + cbPartSize - 1) / cbPartSize;

	for (cbPart = 0; cbPart < cbNumParts; ++cbPart)
	{
		size_t cbChunkStart = cbPart * cbPartSize;
		size_t cbChunkLen = (cbChunkStart + cbPartSize <= cbResultSize) ? cbPartSize : (cbResultSize - cbChunkStart);

		memset(rgchResponse, 0, sizeof(rgchResponse));
		memset(&sb, 0, sizeof(sb));

		sb.m_nMaxSize = sizeof(rgchResponse);
		sb.m_pchBuffer = rgchResponse;
		
		nPacketId = _Client->m_Transactions.m_nCurrentHeldbackPacketId++;

		MSG_BeginWriting(&sb);
			MSG_WriteByte(&sb, s2c_manualmap);
			MSG_WriteLong(&sb, nPacketId);
			MSG_WriteString(&sb, pszString);
			MSG_WriteLong(&sb, (int)cbResultSize); // total size
			MSG_WriteLong(&sb, (int)(cbNumParts - 1 - cbPart)); // parts left
			MSG_WriteLong(&sb, (int)cbPart); // current part
			MSG_WriteLong(&sb, (int)cbChunkLen);
			for (cbIndex = 0; cbIndex < cbChunkLen; cbIndex++)
			{
				MSG_WriteByte(&sb, pResult[cbChunkStart + cbIndex]);
			}
		MSG_EndWriting(&sb);

		if (!SV_Send(_Client, &sb, nPacketId))
		{
			fprintf(stderr, "%s: send failed\n", __func__);
			free(pResult);
			_Client->m_fIsCurrentlyLoadingADll = FALSE;

			return FALSE;
		}
	}

	free(pResult);

	_Client->m_fIsCurrentlyLoadingADll = FALSE;

	return TRUE;
}

/*
===============
SV_ProcessKeepAliveMessage
===============
*/
boolean_t SV_ProcessKeepAliveMessage( client_t* _Client, struct sizebuf_s* _Data, unsigned int _RecursionLevel )
{
	int nAnswer = MSG_ReadLong(_Data);

	if (_Client->m_nKeepAliveMathProblemAnswer != nAnswer)
	{
		fprintf(stdout, "%s: dropping %s:%u because keep alive packet had wrong answer\n", __func__, _Client->m_rgchIPAddress, _Client->m_usRemotePort);
		return FALSE;
	}

	_Client->m_cNumKeepAlivesSent = 0;
	_Client->m_nLastKeepAliveRecvTime = Sys_GetCurrentTimeInMillis();

	return TRUE;
}