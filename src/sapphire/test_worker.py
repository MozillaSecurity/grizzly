"""
Sapphire unit tests
"""

# pylint: disable=protected-access

import socket
from random import choices, randint
from threading import Thread, ThreadError

from pytest import mark, raises

from .job import Job
from .server_map import ServerMap
from .worker import Request, Worker


def test_worker_01(mocker):
    """test a Worker"""
    wthread = mocker.Mock(spec_set=Thread)
    wsocket = mocker.Mock(spec_set=socket.socket)
    worker = Worker(wsocket, wthread)
    # it is assumed that launch() has already been called at this point
    assert worker.is_alive()
    assert wthread.is_alive.call_count == 1
    assert not worker.join(timeout=0)
    assert wthread.join.call_count == 1
    # simulator closing a worker that is alive
    # have shutdown raise OSError for coverage
    wsocket.shutdown.side_effect = (OSError("test"),)
    worker.close()
    assert wsocket.shutdown.call_count == 1
    assert wsocket.close.call_count == 1
    # at this point the worker should be complete
    wthread.is_alive.return_value = False
    assert not worker.is_alive()
    assert worker.join(timeout=0)
    # calling a close when the worker is not alive should do nothing
    worker.close()
    assert wsocket.shutdown.call_count == 1
    assert wsocket.close.call_count == 1


@mark.parametrize(
    "exc",
    [
        TimeoutError("test"),
        OSError("test"),
        BlockingIOError("test"),
    ],
)
def test_worker_02(mocker, exc):
    """test Worker.launch() socket exception cases"""
    mocker.patch("sapphire.worker.Thread", autospec=True)
    serv_con = mocker.Mock(spec_set=socket.socket)
    serv_job = mocker.Mock(spec_set=Job)
    serv_con.accept.side_effect = exc
    mocker.patch("sapphire.worker.select", return_value=([serv_con], None, None))
    assert Worker.launch(serv_con, serv_job) is None
    assert serv_job.accepting.clear.call_count == 0
    assert serv_job.accepting.set.call_count == 0


def test_worker_03(mocker):
    """test Worker.launch() thread exception case"""
    mocker.patch("sapphire.worker.sleep", autospec=True)
    mocker.patch("sapphire.worker.Thread", side_effect=ThreadError("test"))
    serv_con = mocker.Mock(spec_set=socket.socket)
    serv_job = mocker.Mock(spec_set=Job)
    conn = mocker.Mock(spec_set=socket.socket)
    serv_con.accept.return_value = (conn, None)
    mocker.patch("sapphire.worker.select", return_value=([serv_con], None, None))
    assert Worker.launch(serv_con, serv_job) is None
    assert conn.close.call_count == 1
    assert serv_job.accepting.clear.call_count == 0
    assert serv_job.accepting.set.call_count == 1


@mark.parametrize(
    "url",
    [
        "/testfile",
        "/./testfile",
        "http://localhost/testfile",
        "http://127.0.0.1/testfile",
        "http://sub.host:1234/testfile",
    ],
)
def test_worker_04(mocker, tmp_path, url):
    """test Worker.launch()"""
    (tmp_path / "testfile").touch()
    job = Job(tmp_path, required_files=["testfile"])
    clnt_sock = mocker.Mock(spec_set=socket.socket)
    clnt_sock.recv.return_value = f"GET {url} HTTP/1.1".encode()
    serv_sock = mocker.Mock(spec_set=socket.socket)
    serv_sock.accept.return_value = (clnt_sock, None)
    mocker.patch("sapphire.worker.select", return_value=([serv_sock], None, None))
    worker = Worker.launch(serv_sock, job)
    assert worker is not None
    try:
        assert job.is_complete(wait=1)
    finally:
        worker.close()
        if not job.exceptions.empty():
            raise job.exceptions.get()
    assert worker.join(timeout=10)
    assert clnt_sock.sendall.called
    assert serv_sock.accept.call_count == 1
    assert clnt_sock.close.call_count == 1


@mark.parametrize(
    "path, location",
    [
        # no query
        (b"/redirect", b"Location: testfile\r\n"),
        # encoded delimiters are forwarded as-is
        (b"/redirect?a=%26b%23c", b"Location: testfile?a=%26b%23c\r\n"),
        # encoded CR/LF is forwarded as-is
        (b"/redirect?a=%0D%0Ab", b"Location: testfile?a=%0D%0Ab\r\n"),
        # encoded non-ASCII is forwarded as-is
        (b"/redirect?a=%C3%A9", b"Location: testfile?a=%C3%A9\r\n"),
        # raw non-ASCII is percent-encoded
        (b"/redirect?q=\xc3\xa9", b"Location: testfile?q=%C3%A9\r\n"),
        # invalid UTF-8 is replaced and percent-encoded
        (b"/redirect?q=\xff", b"Location: testfile?q=%EF%BF%BD\r\n"),
        # raw control characters are percent-encoded
        (b"/redirect?a\x00\x01\x7fb", b"Location: testfile?a%00%01%7Fb\r\n"),
        # ASCII punctuation is forwarded as-is
        (
            b"/redirect?a=1&b=[x]~!$'()*+,;:@/?",
            b"Location: testfile?a=1&b=[x]~!$'()*+,;:@/?\r\n",
        ),
    ],
)
def test_worker_redirect_query(mocker, tmp_path, path, location):
    """test Worker.launch() redirect forwards the query string unmodified"""
    (tmp_path / "testfile").touch()
    smap = ServerMap()
    smap.set_redirect("redirect", "testfile", required=False)
    job = Job(tmp_path, required_files=["testfile"], server_map=smap)
    clnt_sock = mocker.Mock(spec_set=socket.socket)
    clnt_sock.recv.return_value = b"GET " + path + b" HTTP/1.1"
    serv_sock = mocker.Mock(spec_set=socket.socket)
    serv_sock.accept.return_value = (clnt_sock, None)
    mocker.patch("sapphire.worker.select", return_value=([serv_sock], None, None))
    worker = Worker.launch(serv_sock, job)
    assert worker is not None
    assert worker.join(timeout=10)
    worker.close()
    if not job.exceptions.empty():
        raise job.exceptions.get()
    assert clnt_sock.sendall.call_count == 1
    assert b"307 Temporary Redirect" in clnt_sock.sendall.call_args[0][0]
    assert location in clnt_sock.sendall.call_args[0][0]


def test_worker_file_truncated(mocker, tmp_path):
    """test Worker.launch() serving a file that is truncated while sending"""
    test_file = tmp_path / "testfile"
    test_file.write_bytes(b"a" * Worker.DEFAULT_TX_SIZE * 2)
    job = Job(tmp_path, required_files=["testfile"])
    clnt_sock = mocker.Mock(spec_set=socket.socket)
    clnt_sock.recv.return_value = b"GET /testfile HTTP/1.1"
    # truncate the file after the header is sent
    clnt_sock.sendall.side_effect = lambda _: test_file.write_bytes(b"")
    serv_sock = mocker.Mock(spec_set=socket.socket)
    serv_sock.accept.return_value = (clnt_sock, None)
    mocker.patch("sapphire.worker.select", return_value=([serv_sock], None, None))
    worker = Worker.launch(serv_sock, job)
    assert worker is not None
    try:
        assert job.is_complete(wait=1)
    finally:
        worker.close()
        if not job.exceptions.empty():
            raise job.exceptions.get()
    assert worker.join(timeout=10)
    assert clnt_sock.sendall.call_count == 1


@mark.parametrize(
    "req, response",
    [
        (b"a", b"400 Bad Request"),
        (b"BAD / HTTP/1.1", b"405 Method Not Allowed"),
    ],
)
def test_worker_05(mocker, tmp_path, req, response):
    """test Worker.launch() with invalid/unsupported requests"""
    (tmp_path / "testfile").touch()
    job = Job(tmp_path, required_files=["testfile"])
    clnt_sock = mocker.Mock(spec_set=socket.socket)
    clnt_sock.recv.return_value = req
    serv_sock = mocker.Mock(spec_set=socket.socket)
    serv_sock.accept.return_value = (clnt_sock, None)
    mocker.patch("sapphire.worker.select", return_value=([serv_sock], None, None))
    worker = Worker.launch(serv_sock, job)
    assert worker is not None
    assert worker.join(timeout=10)
    worker.close()
    if not job.exceptions.empty():
        raise job.exceptions.get()
    assert serv_sock.accept.call_count == 1
    assert clnt_sock.close.call_count == 1
    assert clnt_sock.sendall.called
    assert response in clnt_sock.sendall.call_args[0][0]


def test_worker_06(mocker):
    """test Worker.handle_request() socket errors"""
    serv_con = mocker.Mock(spec_set=socket.socket)
    serv_con.recv.side_effect = OSError
    serv_job = mocker.Mock(spec_set=Job)
    Worker.handle_request(serv_con, serv_job)
    assert serv_job.accepting.set.call_count == 1
    assert serv_con.sendall.call_count == 0
    assert serv_con.shutdown.call_count == 0
    assert serv_con.close.call_count == 1


@mark.parametrize(
    "output, expected",
    [
        # _200_header()
        (
            Worker._200_header(10, "text/html"),
            (b"HTTP/1.1 200 OK", b"Content-Length: 10", b"Content-Type: text/html"),
        ),
        # _307_redirect()
        (
            Worker._307_redirect("http://some.test.url"),
            (b"HTTP/1.1 307 Temporary Redirect", b"Location: http://some.test.url"),
        ),
        # _4xx_page() without close timeout
        (
            Worker._4xx_page(400, "Bad Request"),
            (b"HTTP/1.1 400 Bad Request", b"Content-Length: ", b"400!"),
        ),
        # _4xx_page() with close timeout
        (
            Worker._4xx_page(404, "Not Found", close=10),
            (
                b"HTTP/1.1 404 Not Found",
                b"Content-Length: ",
                b"window.onload = () => { window.setTimeout(window.close, 10000) }",
            ),
        ),
    ],
)
def test_response_data(output, expected):
    """test response data generation"""
    for value in expected:
        assert value in output
    # common headers
    assert b"Connection: close\r\n" in output
    assert b"Cross-Origin-Embedder-Policy: require-corp\r\n" in output
    assert b"Cross-Origin-Opener-Policy: same-origin\r\n" in output
    assert b"\r\n\r\n" in output


@mark.parametrize(
    "req, method, scheme, path",
    [
        (b"GET / HTTP/1.1\r\n", "GET", "", "/"),
        (b"GET /foo HTTP/1.1\r\n", "GET", "", "/foo"),
        (b"GET /foo/bar HTTP/1.1\r\n", "GET", "", "/foo/bar"),
        (b"GET /foo;bar HTTP/1.1\r\n", "GET", "", "/foo;bar"),
        (b"GET http://foo/ HTTP/1.1\r\n", "GET", "http", "/"),
        (b"GET http://foo/bar HTTP/1.1\r\n", "GET", "http", "/bar"),
        (b"GET /test%23case.html HTTP/1.1\r\n", "GET", "", "/test#case.html"),
        (b"GET /a%3Fb.html HTTP/1.1\r\n", "GET", "", "/a?b.html"),
    ],
)
def test_response_01(req, method, scheme, path):
    """test Request.parse() success"""
    request = Request.parse(req)
    assert request.method == method
    assert request.url.path == path
    assert request.url.scheme == scheme


def test_response_05():
    """test Request.parse() decodes path and query after splitting"""
    request = Request.parse(b"GET /a?b=%23c HTTP/1.1")
    assert request is not None
    assert request.url.path == "/a"
    assert request.url.query == "b=#c"
    assert request.raw_query == "b=%23c"


def test_response_06():
    """test Request.parse() removes decoded tab, CR and LF characters"""
    request = Request.parse(b"GET /a%0Ab?c=%0D%0Ad%09e HTTP/1.1")
    assert request is not None
    assert request.url.path == "/ab"
    assert request.url.query == "c=de"
    assert request.raw_query == "c=%0D%0Ad%09e"


@mark.parametrize(
    "req",
    [
        b"",
        b"a",
        # Invalid IPv6 URL
        b"GET http://[test/ HTTP/1.1",
        # Missing Path
        b"GET  HTTP/1.1",
        # Invalid Path
        b"GET a a a a a HTTP/1.1",
        # Invalid characters under NFKC normalization
        b"GET http://\xe2\x84\x80/ HTTP/1.1",
        # Missing method
        b" / HTTP/1.1",
    ],
)
def test_response_02(req):
    """test Request.parse() failures"""
    assert Request.parse(req) is None


def test_response_03(mocker):
    """test Request.parse() fail to parse"""
    mocker.patch("sapphire.worker.urlsplit", side_effect=ValueError("foo"))
    with raises(ValueError, match="foo"):
        Request.parse(b"GET http://foo HTTP/1.1")


def test_response_04():
    """test Request.parse() by passing random urls"""
    # skip whitespace bytes, they would not match the request pattern
    pool = [x for x in range(256) if not bytes([x]).isspace()]
    for _ in range(1000):
        # create random 'netloc' from raw bytes
        chars = bytes(choices(pool, k=randint(1, 8)))
        Request.parse(b"GET http://" + chars + b"/ HTTP/1.1")


@mark.parametrize(
    "req",
    [
        # invalid IPvFuture address
        b"GET http://[v]/ HTTP/1.1",
        # IPv4 address in brackets
        b"GET http://[1.2.3.4]/ HTTP/1.1",
    ],
)
def test_response_07(req):
    """test Request.parse() handles invalid bracketed hosts"""
    # depending on the Python version these may or may not fail to parse
    Request.parse(req)
