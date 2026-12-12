# Optional site policy for nir (NOT part of Zeek's defaults; label any evidence it produces as such).
#  * request_id         the client's X-Request-ID header. Zeek's default http.log has no request
#                       identifier, so without this nir names Zeek requests by uid and trans_depth.
#                       Several X-Request-ID headers on one request are joined with "," and nir then
#                       treats the id as ambiguous (finding C2), never picking one.
#  * nir_reply_ts       network time when Zeek parsed the response status line (first response
#                       bytes) of the final (non-1xx) response.
#  * nir_reply_done_ts  network time when the response message was complete.
# Default http.log has no response timing at all (finding Z4); these two fields give nir the
# app (request -> first response byte) and transfer (first -> last byte) phases.
module NIR;

redef record HTTP::Info += {
	request_id: string &log &optional;
	nir_reply_ts: time &log &optional;
	nir_reply_done_ts: time &log &optional;
};

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( ! is_orig || name != "X-REQUEST-ID" || ! c?$http )
		return;
	if ( c$http?$request_id )
		c$http$request_id = c$http$request_id + "," + value;
	else
		c$http$request_id = value;
	}

# Runs after base/protocols/http (priority 5) has selected the record of the current response.
event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
	{
	if ( c?$http && code >= 200 && ! c$http?$nir_reply_ts )
		c$http$nir_reply_ts = network_time();
	}

# Between base's state update (priority 5) and its Log::write (priority -5).
event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=0
	{
	if ( ! is_orig && c?$http && c$http?$nir_reply_ts )
		c$http$nir_reply_done_ts = network_time();
	}
