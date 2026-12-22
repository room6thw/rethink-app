
s?.let { summary ->
    LanBridgeServer.emitEvent(JSONObject().apply {
        put("type", "flow_close")
        put("cid", summary.cid)
        put("uid", summary.uid)
        put("rxBytes", summary.rx)
        put("txBytes", summary.tx)
        put("durationMs", summary.duration)
    })
}
