// net.h -- wrapper over socket functions.

_EXTERN_C_BEGIN

//
// net.c
//
socket_t NET_Socket( int _Level, int _Type, int _Proto );
int NET_SetSockOption( socket_t _Socket, int _Level, int _OptionName, const void* _OptionValue, socklen_t _OptionLength );
int NET_Receive( socket_t _Socket, char* _Buffer, int _BufferLength, int _Flags );
int NET_ReceiveFrom( socket_t _Socket, char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _Address, socklen_t* _AddressLength );
int NET_Shutdown( socket_t _Socket, int _How );
int NET_Send( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags );
int NET_SendTo( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags, struct sockaddr* _DestinationAddress, socklen_t _AddressLength );
int NET_Listen( socket_t _Socket, int _Backlog );
int NET_Bind( socket_t _Socket, const struct sockaddr* _Name, int _NameLength );
unsigned short NET_NetShortToHostShort( unsigned short _NetShort );
unsigned short NET_HostShortToNetShort( unsigned short _HostShort );
socket_t NET_Accept( socket_t _Socket, struct sockaddr* _Address, socklen_t* _AddressLength );
int NET_InetPton( int _Type, const char* _Addr, void* _Destination );
int NET_Connect( socket_t _Socket, struct sockaddr* _Name, int _NameLength );
int NET_FullSend( socket_t _Socket, const char* _Buffer, int _BufferLength, int _Flags );
int NET_GetPacket( socket_t _Socket, struct sizebuf_s* _Out );

//
// net_ws.c
//
#ifdef _WIN32
void NET_InitWS( void );
int NET_WSCleanup( void );
int NET_WSGetLastError( void );
int NET_WSCloseSocket( socket_t _Socket );
int NET_WSIOCTLSocket( socket_t _Socket, long _Command, int* _Arg );
#endif //_WIN32

_EXTERN_C_END