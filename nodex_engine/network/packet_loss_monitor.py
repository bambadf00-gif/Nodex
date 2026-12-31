"""Summarize packet-loss and counter-drop measurements."""


def summarize_packet_loss(previous, current):
    def delta(key):
        if previous is None:
            return 0
        before = previous.get(key)
        after = current.get(key)
        if not isinstance(before, (int, float)) or not isinstance(after, (int, float)):
            return 0
        return max(0, after - before)

    return {
        "drops_in": delta("drops_in"),
        "drops_out": delta("drops_out"),
        "errors_in": delta("errors_in"),
        "errors_out": delta("errors_out"),
        "packets_received_delta": delta("packets_received"),
        "packets_sent_delta": delta("packets_sent"),
    }
