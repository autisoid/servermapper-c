// comnbothdefs.h -- shared defines/typedefs between client and server

#ifndef SMSVCLDEF_H_GUARD
#define SMSVCLDEF_H_GUARD

#include "sys.h"
#include "protocol.h"
#include "net.h"
#include "mapper_shared.h"

#ifdef _WIN32
#define Q_strcasecmp _stricmp
#define Q_strncasecmp _strnicmp
typedef unsigned long threadres_t;
#endif //_WIN32

#ifdef __linux__
#define Q_strcasecmp strcasecmp
#define Q_strncasecmp strncasecmp
typedef void* threadres_t;
#endif //__linux__

#define BIT(_Bit) (1 << _Bit)

#define MAX_SMPATH 128 // our own MAX_PATH

typedef enum {
	cas_none = BIT(0),
	cas_has_sequence_number = BIT(1),
	cas_has_prime_number = BIT(2),
	cas_has_primitive_root = BIT(3),
	cas_has_public_key = BIT(4),
	cas_ready = cas_has_prime_number | cas_has_primitive_root | cas_has_public_key
} client_acknowledgment_state_t;

#define MAX_MSG_PARSE_RECURSION_LEVEL 16

#endif //SMSVCLDEF_H_GUARD