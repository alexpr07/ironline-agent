core.register_action("ironline_check", { "http-req" }, function(txn)
    local client = core.httpclient()
    local ok, response = pcall(function()
        return client:get({
            url = "http://127.0.0.1:9099/check", timeout = 50,
            headers = {
                ["X-Real-IP"] = { tostring(txn.f:src()) },
                ["X-Original-URI"] = { txn.sf:url() },
                ["X-Original-Method"] = { txn.sf:method() },
                ["X-Original-Host"] = { txn.sf:req_hdr("host") or "" },
                ["User-Agent"] = { txn.sf:req_hdr("user-agent") or "" },
            },
        })
    end)
    if ok and response and response.status == 403 then
        txn:set_var("txn.ironline_denied", true)
    end
end)
