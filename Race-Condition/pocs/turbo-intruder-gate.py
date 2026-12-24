def queueRequests(target, wordlists):
    engine = RequestEngine(
        endpoint=target.endpoint,
        concurrentConnections=1,
        engine=Engine.BURP,
    )

    for i in range(50):
        #`Replace %s with a placeholder and queue requests in one gate.`
          engine.queue(target.req, f"<PLACEHOLDER_PREFIX>{i}", gate="race1")

    engine.openGate("race1")


def handleResponse(req, interesting):
    table.add(req)
