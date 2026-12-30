#include "EverParseEndianness.h"
#define EVERPARSE_SUCCESS 0ul
#define EVERPARSE_ERROR_GENERIC 1uL
#define EVERPARSE_ERROR_NOT_ENOUGH_DATA 2uL
#define EVERPARSE_ERROR_IMPOSSIBLE 3uL
#define EVERPARSE_ERROR_LIST_SIZE_NOT_MULTIPLE 4uL
#define EVERPARSE_ERROR_ACTION_FAILED 5uL
#define EVERPARSE_ERROR_CONSTRAINT_FAILED 6uL
#define EVERPARSE_ERROR_UNEXPECTED_PADDING 7uL
// Probe wrapper error codes
#define EVERPARSE_PROBE_FAILURE_INCORRECT_SIZE 256uL
#define EVERPARSE_PROBE_FAILURE_INIT 257uL
#define EVERPARSE_PROBE_FAILURE_PROBE 258uL
#define EVERPARSE_PROBE_FAILURE_VALIDATION 259uL

#ifdef __cplusplus
extern "C" {
#endif
BOOLEAN WireCheckHeader(uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteHeader(uint8_t *base, uint32_t len);

BOOLEAN WireCheckInitiation(uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInitiation(uint8_t *base, uint32_t len);

BOOLEAN WireCheckResponse(uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteResponse(uint8_t *base, uint32_t len);

BOOLEAN WireCheckCookieReply(uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteCookieReply(uint8_t *base, uint32_t len);

BOOLEAN WireCheckData(uint32_t datagram_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteData(uint32_t datagram_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIpv4(uint32_t plaintext_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIpv4(uint32_t plaintext_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIpv6(uint32_t plaintext_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIpv6(uint32_t plaintext_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckVnetHdr(uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteVnetHdr(uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIpv4header(uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIpv4header(uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerTcp(uint32_t segment_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerTcp(uint32_t segment_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerUdp(uint32_t segment_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerUdp(uint32_t segment_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIpv4tcpRun(uint8_t vihl, uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIpv4tcpRun(uint8_t vihl, uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIpv6tcpRun(uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIpv6tcpRun(uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckLinkReply(uint32_t msg_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteLinkReply(uint32_t msg_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCtlMessage(uint32_t plain_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteCtlMessage(uint32_t plain_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckInnerIcmpHead(uint32_t icmp_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteInnerIcmpHead(uint32_t icmp_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckRouteReply(uint32_t msg_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteRouteReply(uint32_t msg_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckRtAttrList(uint32_t list_len, uint8_t *base, uint32_t len);

BOOLEAN WireCheckCompleteRtAttrList(uint32_t list_len, uint8_t *base, uint32_t len);
#ifdef __cplusplus
}
#endif
