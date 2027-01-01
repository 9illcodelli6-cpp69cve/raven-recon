def test_ctrl_c_during_a_wait_does_not_lock_up():
    """The handler runs in the thread that waits, and that one may hold the event's own lock at this very moment."""
    import threading
    from raven.active.http import stop_on_signal
    event, done = threading.Event(), threading.Event()

    def main_thread():
        with event._cond:                            # where Event.wait() is when the signal arrives
            stop_on_signal(event)(2, None)
        done.set()
    threading.Thread(target=main_thread, daemon=True).start()
    assert done.wait(5) and event.wait(5)
