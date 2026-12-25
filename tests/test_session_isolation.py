from backend.schemas import ChatRequest


def test_requests_without_session_id_do_not_share_history():
    assert ChatRequest(message="a").session_id != ChatRequest(message="b").session_id
