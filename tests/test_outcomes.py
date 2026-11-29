from bantime.outcomes import GUESS, KNOCK, RETURNED, Attempt, Deduper, PendingBuffer, events_for

DAY = 86400.0


def test_attempt_before_exposure_counts_nothing():
    assert events_for(Attempt("i", 99.0, KNOCK), first_exposed=100.0, returned_already=False, window=DAY) == []


def test_knock_inside_window_is_knock_only():
    assert events_for(Attempt("i", 100 + DAY - 1, KNOCK), 100.0, False, DAY) == [KNOCK]


def test_knock_at_exactly_24h_is_returned():
    assert events_for(Attempt("i", 100 + DAY, KNOCK), 100.0, False, DAY) == [KNOCK, RETURNED]


def test_returned_sent_once():
    assert events_for(Attempt("i", 100 + 2 * DAY, KNOCK), 100.0, True, DAY) == [KNOCK]


def test_guess_never_triggers_returned():
    # the primary metric is about connection attempts wherever they land; guesses only reach sshd
    assert events_for(Attempt("i", 100 + 2 * DAY, GUESS), 100.0, False, DAY) == [GUESS]


def test_deduper_counts_syn_retransmits_once():
    d = Deduper(ttl=180)
    assert d.first_time("i", "40000", 0.0)
    assert not d.first_time("i", "40000", 3.0)    # retransmitted SYN
    assert d.first_time("i", "40001", 3.0)        # new source port = new attempt
    assert d.first_time("i", "40000", 200.0)      # after ttl the pair can count again


def test_pending_buffer_expires_and_takes():
    b = PendingBuffer(ttl=60)
    b.add(Attempt("i", 0.0, KNOCK, "1"))
    b.add(Attempt("i", 50.0, KNOCK, "2"))
    got = b.take("i", now=100.0)
    assert [a.key for a in got] == ["2"]
    assert b.take("i", now=100.0) == []
    b.add(Attempt("j", 0.0, KNOCK))
    b.expire(now=1000.0)
    assert len(b) == 0
