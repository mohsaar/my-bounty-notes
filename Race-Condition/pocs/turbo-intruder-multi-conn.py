# مرجع توثيقي لتهيئة تعدد الاتصالات في Turbo Intruder (للاختبار المصرح به فقط)

def queueRequests(target, wordlists):
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=30,
        requestsPerConnection=100,
        pipeline=False,
    )

    request_count = 30
    payload_prefix = "<PLACEHOLDER_PREFIX>"
    gate_name = "race1"

    for i in range(request_count):
        engine.queue(target.req, f"{payload_prefix}{i}", gate=gate_name)

    engine.openGate(gate_name)
    engine.complete(timeout=60)


def handleResponse(req, interesting):
    table.add(req)
