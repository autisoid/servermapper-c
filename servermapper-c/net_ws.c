// net_ws.c -- Winsock2 networking

#include "common.h"

#ifdef _WIN32
#include "net.h"

#define GET_EXPORT(_ExportName) do { g_pfn_ ## _ExportName = (pfn_ ## _ExportName ## _t)GetProcAddress(hWinSock, #_ExportName); if (!g_pfn_ ## _ExportName) Sys_Error("%s: failure getting %s export", __func__, #_ExportName); } while (0)

typedef SOCKET(WINAPI* pfn_socket_t)( int _Level, int _Type, int _Proto );
typedef int(WINAPI* pfn_setsockopt_t)( SOCKET _Socket, int _Level, int _OptionName, const void* _OptionValue, socklen_t _OptionLength );
typedef int(WINAPI* pfn_recv_t)( SOCKET _Socket, char* _Buffer, int _BufferLength, int _Flags );
typedef int(WINAPI* pfn_shutdown_t)( SOCKET _Socket, int _How );
typedef int(WINAPI* pfn_send_t)( SOCKET _Socket, const char* _Buffer, int _BufferLength, int _Flags );
typedef int(WINAPI* pfn_listen_t)( SOCKET _Socket, int _Backlog );
typedef int(WINAPI* pfn_bind_t)( SOCKET _Socket, const struct sockaddr* _Name, int _NameLength );
typedef unsigned short(WINAPI* pfn_ntohs_t)( unsigned short _NetShort );
typedef pfn_ntohs_t pfn_htons_t;
typedef SOCKET(WINAPI* pfn_accept_t)( SOCKET _Socket, struct sockaddr* _Address, int* _AddressLength );
typedef int(WINAPI* pfn_WSAStartup_t)( WORD _VersionRequested, LPWSADATA _WSAData );
typedef int(WINAPI* pfn_WSACleanup_t)( void );
typedef int(WINAPI* pfn_WSAGetLastError_t)( void );
typedef int(WINAPI* pfn_closesocket_t)( SOCKET _Socket );
typedef int(WINAPI* pfn_ioctlsocket_t)( SOCKET _Socket, long _Command, unsigned long* _Arg );
typedef int(WINAPI* pfn_inet_pton_t)( int _Type, const char* _Addr, void* _Destination );
typedef int(WINAPI* pfn_connect_t)( SOCKET _Socket, struct sockaddr* _Name, int _NameLength );
typedef int(WINAPI* pfn_recvfrom_t)( SOCKET _Socket, char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _Address, socklen_t* _AddressLength );
typedef int(WINAPI* pfn_sendto_t)( SOCKET _Socket, const char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _DestinationAddress, socklen_t _AddressLength );

pfn_socket_t g_pfn_socket;
pfn_setsockopt_t g_pfn_setsockopt;
pfn_recv_t g_pfn_recv;
pfn_shutdown_t g_pfn_shutdown;
pfn_send_t g_pfn_send;
pfn_listen_t g_pfn_listen;
pfn_bind_t g_pfn_bind;
pfn_ntohs_t g_pfn_ntohs;
pfn_accept_t g_pfn_accept;
pfn_WSAStartup_t g_pfn_WSAStartup;
pfn_WSACleanup_t g_pfn_WSACleanup;
pfn_WSAGetLastError_t g_pfn_WSAGetLastError;
pfn_closesocket_t g_pfn_closesocket;
pfn_ioctlsocket_t g_pfn_ioctlsocket;
pfn_htons_t g_pfn_htons;
pfn_inet_pton_t g_pfn_inet_pton;
pfn_connect_t g_pfn_connect;
pfn_recvfrom_t g_pfn_recvfrom;
pfn_sendto_t g_pfn_sendto;

socket_t NET_Socket( int _Level, int _Type, int _Proto )
{
	if (!g_pfn_socket)
		return INVALID_SOCKET;

	return g_pfn_socket(_Level, _Type, _Proto);
}

int NET_SetSockOption( socket_t _Socket, int _Level, int _OptionName, const void* _OptionValue, socklen_t _OptionLength )
{
	if (!g_pfn_setsockopt)
		return SOCKET_ERROR;

	return g_pfn_setsockopt(_Socket, _Level, _OptionName, _OptionValue, _OptionLength);
}

int NET_Receive( socket_t _Socket, char* _Buffer, int _BufferLength, int _Flags )
{
	if (!g_pfn_recv)
		return SOCKET_ERROR;

	return g_pfn_recv(_Socket, _Buffer, _BufferLength, _Flags);
}

int NET_ReceiveFrom( socket_t _Socket, char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _Address, socklen_t* _AddressLength )
{
	if (!g_pfn_recvfrom)
		return SOCKET_ERROR;

	return g_pfn_recvfrom(_Socket, _Buffer, _BufferLength, _Flags, _Address, _AddressLength);
}

int NET_Shutdown( socket_t _Socket, int _How )
{
	if (!g_pfn_shutdown)
		return SOCKET_ERROR;

	return g_pfn_shutdown(_Socket, _How);
}

int NET_Send( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags )
{
	if (!g_pfn_send)
		return SOCKET_ERROR;

	return g_pfn_send(_Socket, _Buffer, _BufferLength, _Flags);
}

int NET_SendTo( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _DestinationAddress, socklen_t _AddressLength )
{
	if (!g_pfn_sendto)
		return SOCKET_ERROR;

	return g_pfn_sendto(_Socket, _Buffer, _BufferLength, _Flags, _DestinationAddress, _AddressLength);
}

int NET_Listen( socket_t _Socket, int _Backlog )
{
	if (!g_pfn_listen)
		return SOCKET_ERROR;

	return g_pfn_listen(_Socket, _Backlog);
}

int NET_Bind( socket_t _Socket, const struct sockaddr* _Name, int _NameLength )
{
	if (!g_pfn_bind)
		return SOCKET_ERROR;

	return g_pfn_bind(_Socket, _Name, _NameLength);
}

unsigned short NET_NetShortToHostShort( unsigned short _NetShort )
{
	if (!g_pfn_ntohs)
		return SOCKET_ERROR;

	return g_pfn_ntohs(_NetShort);
}

unsigned short NET_HostShortToNetShort( unsigned short _HostShort )
{
	if (!g_pfn_htons)
		return SOCKET_ERROR;

	return g_pfn_htons(_HostShort);
}

socket_t NET_Accept( socket_t _Socket, struct sockaddr* _Address, socklen_t* _AddressLength )
{
	if (!g_pfn_accept)
		return INVALID_SOCKET;

	return g_pfn_accept(_Socket, _Address, _AddressLength);
}

int NET_InetPton( int _Type, const char* _Addr, void* _Destination )
{
	if (!g_pfn_inet_pton)
		return SOCKET_ERROR;

	return g_pfn_inet_pton(_Type, _Addr, _Destination);
}

int NET_Connect( socket_t _Socket, struct sockaddr* _Name, int _NameLength )
{
	if (!g_pfn_connect)
		return SOCKET_ERROR;

	return g_pfn_connect(_Socket, _Name, _NameLength);
}

int NET_FullSend( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags )
{
#if 0
	int nTotal = 0;
	while (nTotal < _BufferLength)
	{
		int n = NET_Send(_Socket, _Buffer + nTotal, _BufferLength - nTotal, _Flags);
		if (n == SOCKET_ERROR) return SOCKET_ERROR;
		if (n == 0) return 0;
		nTotal += n;
	}
	return nTotal;
#else
	int cSent = NET_Send(_Socket, _Buffer, _BufferLength, _Flags);
	int nErr;

	if (cSent == SOCKET_ERROR)
	{
		nErr = NET_WSGetLastError();

		switch (nErr)
		{
		case WSAEWOULDBLOCK:
		{
			cSent = _BufferLength;
		}
			break;
		case WSAECONNRESET:
		{
			fprintf(stderr, "%s: an existing connection was forcibly closed by the remote host\n", __func__);
			return SOCKET_ERROR;
		}
			break;
		default:
		{
			fprintf(stderr, "%s: unknown error: %d\n", __func__, nErr);
		}
			break;
		}
	}

	return cSent;
#endif
}

int NET_GetPacket( socket_t _Socket, struct sizebuf_s* _Out )
{
	int				iRet;
	struct sockaddr from;
	socklen_t		nFromLen;
	int				nErr;

	if (!_Socket)
		return FALSE;

	nFromLen = sizeof(from);
	iRet = NET_ReceiveFrom(_Socket, _Out->m_pchBuffer, _Out->m_nMaxSize, 0, &from, &nFromLen);
	if (iRet != -1)
	{
		//if (_Out->m_nMaxSize != iRet)
		//{
		//	fprintf(stderr, "%s: short recv\n", __func__);
		//}
		_Out->m_nCurSize = 0;
		_Out->m_nMaxSize = iRet;
	}
	else
	{
		nErr = NET_WSGetLastError();
		switch (nErr)
		{
		case WSAEWOULDBLOCK:
			iRet = -1337;
			break;
		case WSAEMSGSIZE:
			fprintf(stderr, "%s: incoming message was oversized\n", __func__);
			break;
		case WSAECONNRESET:
		{
			fprintf(stderr, "%s: an existing connection was forcibly closed by the remote host\n", __func__);
			return FALSE;
		}
			break;
		default:
		{
			fprintf(stderr, "%s: unknown error: %d\n", __func__, nErr);
		}
			break;
		}
	}

	return iRet;
}

void NET_InitWS( void )
{
	WSADATA WSAData;
	HMODULE hWinSock;
	int iResult;
	
	hWinSock = LoadLibraryA("Ws2_32");
	if (!hWinSock)
	{
		Sys_Error("%s: hWinSock is NULL\n", __func__);
		return;
	}

	memset(&WSAData, 0, sizeof(WSAData));

	GET_EXPORT(WSAStartup);
	GET_EXPORT(WSACleanup);
	GET_EXPORT(WSAGetLastError);

	iResult = g_pfn_WSAStartup(MAKEWORD(2, 2), &WSAData);
	if (iResult != NO_ERROR)
	{
		Sys_DoWindowsSocketCleanup();
		Sys_Error("%s: WSAStartup returned something different than NO_ERROR: %d (%d)\n", iResult, NET_WSGetLastError());
	}

	GET_EXPORT(socket);
	GET_EXPORT(setsockopt);
	GET_EXPORT(recv);
	GET_EXPORT(shutdown);
	GET_EXPORT(send);
	GET_EXPORT(listen);
	GET_EXPORT(bind);
	GET_EXPORT(ntohs);
	GET_EXPORT(accept);
	GET_EXPORT(closesocket);
	GET_EXPORT(ioctlsocket);
	GET_EXPORT(htons);
	GET_EXPORT(inet_pton);
	GET_EXPORT(connect);
	GET_EXPORT(recvfrom);
	GET_EXPORT(sendto);
}

int NET_WSCleanup( void )
{
	if (!g_pfn_WSACleanup)
		return 1;

	return g_pfn_WSACleanup();
}

int NET_WSGetLastError( void )
{
	if (!g_pfn_WSAGetLastError)
		return NO_ERROR;

	return g_pfn_WSAGetLastError();
}

int NET_WSCloseSocket( socket_t _Socket )
{
	if (!g_pfn_closesocket)
		return SOCKET_ERROR;

	return g_pfn_closesocket(_Socket);
}

int NET_WSIOCTLSocket( socket_t _Socket, long _Command, int* _Arg )
{
	if (!g_pfn_ioctlsocket)
		return SOCKET_ERROR;

	return g_pfn_ioctlsocket(_Socket, _Command, (unsigned long*)_Arg);
}

#endif //_WIN32