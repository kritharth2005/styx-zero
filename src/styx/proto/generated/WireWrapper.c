#include "WireWrapper.h"
#include "EverParse.h"
#include "Wire.h"

void WireEverParseError(const char *StructName, const char *FieldName, const char *Reason);

static
void DefaultErrorHandler(
	const char *typename_s,
	const char *fieldname,
	const char *reason,
	uint64_t error_code,
	uint8_t *context,
	EVERPARSE_INPUT_BUFFER input,
	uint64_t start_pos)
{
	EVERPARSE_ERROR_FRAME *frame = (EVERPARSE_ERROR_FRAME*)context;
	EverParseDefaultErrorHandler(
		typename_s,
		fieldname,
		reason,
		error_code,
		frame,
		input,
		start_pos
	);
}

BOOLEAN WireCheckHeader(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateHeader( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteHeader(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateHeader( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_Header", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInitiation(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInitiation( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInitiation(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInitiation( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_Initiation", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckResponse(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateResponse( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteResponse(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateResponse( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_Response", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCookieReply(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateCookieReply( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteCookieReply(uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateCookieReply( (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_CookieReply", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckData(uint32_t datagram_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateData(datagram_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteData(uint32_t datagram_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateData(datagram_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_Data", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIpv4(uint32_t plaintext_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4(plaintext_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIpv4(uint32_t plaintext_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4(plaintext_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIpv4", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIpv6(uint32_t plaintext_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv6(plaintext_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIpv6(uint32_t plaintext_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv6(plaintext_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIpv6", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckVnetHdr(uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateVnetHdr(packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteVnetHdr(uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateVnetHdr(packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_VnetHdr", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIpv4header(uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4header(packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIpv4header(uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4header(packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIpv4Header", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerTcp(uint32_t segment_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerTcp(segment_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerTcp(uint32_t segment_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerTcp(segment_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerTcp", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerUdp(uint32_t segment_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerUdp(segment_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerUdp(uint32_t segment_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerUdp(segment_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerUdp", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIpv4tcpRun(uint8_t vihl, uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4tcpRun(vihl, doff, packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIpv4tcpRun(uint8_t vihl, uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv4tcpRun(vihl, doff, packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIpv4TcpRun", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIpv6tcpRun(uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv6tcpRun(doff, packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIpv6tcpRun(uint8_t doff, uint32_t packet_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIpv6tcpRun(doff, packet_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIpv6TcpRun", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckLinkReply(uint32_t msg_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateLinkReply(msg_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteLinkReply(uint32_t msg_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateLinkReply(msg_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_LinkReply", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCtlMessage(uint32_t plain_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateCtlMessage(plain_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteCtlMessage(uint32_t plain_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateCtlMessage(plain_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_CtlMessage", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckInnerIcmpHead(uint32_t icmp_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIcmpHead(icmp_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteInnerIcmpHead(uint32_t icmp_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateInnerIcmpHead(icmp_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_InnerIcmpHead", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckRouteReply(uint32_t msg_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateRouteReply(msg_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteRouteReply(uint32_t msg_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateRouteReply(msg_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_RouteReply", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckRtAttrList(uint32_t list_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateRtAttrList(list_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	return TRUE;
}

BOOLEAN WireCheckCompleteRtAttrList(uint32_t list_len, uint8_t *base, uint32_t len) {
	EVERPARSE_ERROR_FRAME frame;
	frame.filled = FALSE;
	uint64_t ep_status = WireValidateRtAttrList(list_len,  (uint8_t*)&frame, &DefaultErrorHandler, base, len, 0);

	if (EverParseIsError(ep_status))
	{
		if (frame.filled)
		{
			WireEverParseError(frame.typename_s, frame.fieldname, frame.reason);
		}
		return FALSE;
	}
	if (EverParseGetValidatorErrorPos(ep_status) != (uint64_t)len)
	{
		WireEverParseError("_RtAttrList", "", "unexpected trailing bytes");
		return FALSE;
	}
	return TRUE;
}
