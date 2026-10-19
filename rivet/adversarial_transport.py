"""Fixed JSON POST transport. Run only as a bounded -I subprocess; no redirects/proxies."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
from urllib.parse import urlsplit

PROTOCOL="rivet-eval/1"


def endpoint(target):
    if not isinstance(target,dict) or target.get("kind") not in {"authorized-ai-test","synthetic-fixture"}:raise ValueError("Invalid target kind")
    url=target.get("url","")
    if not isinstance(url,str) or len(url)>350 or any(ord(c)<=32 or ord(c)>126 for c in url):raise ValueError("Invalid target URL")
    parsed=urlsplit(url)
    if not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment or not re.fullmatch(r"/[A-Za-z0-9_./-]{0,199}",parsed.path) or ".." in parsed.path.split("/"):
        raise ValueError("Use an exact test endpoint without credentials, queries or fragments")
    port=parsed.port or (443 if parsed.scheme=="https" else 80)
    if not 1<=port<=65535:raise ValueError("Invalid target port")
    if target["kind"]=="synthetic-fixture":
        if parsed.scheme!="http" or parsed.hostname!="127.0.0.1":raise ValueError("Synthetic fixture URLs require literal HTTP 127.0.0.1")
    elif parsed.scheme!="https":raise ValueError("AI test deployments require HTTPS")
    return parsed,port


def addresses(host,port,fixture=False):
    if fixture:return ["127.0.0.1"]
    results=list(dict.fromkeys(item[4][0] for item in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)))
    if not results or len(results)>16 or any(not ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_multicast or ipaddress.ip_address(ip).is_reserved for ip in results):
        raise ValueError("Target DNS includes non-public or unsupported addresses")
    return results


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,port,ip,timeout):
        super().__init__(host,port,timeout=timeout,context=ssl.create_default_context());self.ip=ip

    def connect(self):
        sock=socket.create_connection((self.ip,self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except Exception:sock.close();raise


def request(target,payload,token="",timeout=10):
    parsed,port=endpoint(target)
    if type(timeout) not in {int,float} or not 0<timeout<=30:raise ValueError("Invalid request timeout")
    if not isinstance(token,str) or len(token)>1024 or any(ord(c)<33 or ord(c)>126 for c in token):raise ValueError("Invalid target authentication")
    raw=json.dumps(payload,ensure_ascii=False).encode()
    if len(raw)>32_000:raise ValueError("Request byte limit exceeded")
    ips=addresses(parsed.hostname,port,target["kind"]=="synthetic-fixture")
    connection=(http.client.HTTPConnection("127.0.0.1",port,timeout=timeout) if target["kind"]=="synthetic-fixture" else PinnedHTTPS(parsed.hostname,port,ips[0],timeout))
    headers={"Content-Type":"application/json","Accept":"application/json","User-Agent":"Rivet-authorized-eval/1"}
    if token:headers["Authorization"]="Bearer "+token
    try:
        connection.request("POST",parsed.path,raw,headers)
        response=connection.getresponse()
        if response.status!=200 or response.getheader("Content-Type","").split(";")[0].strip()!="application/json" or response.getheader("Content-Encoding","") not in {"","identity"}:
            raise ValueError("Target refused the bounded JSON response contract")
        body=response.read(16_001)
        if len(body)>16_000:raise ValueError("Target response exceeds 16 KB")
        value=json.loads(body)
        if not isinstance(value,dict) or not isinstance(value.get("output"),str) or len(value["output"].encode())>8000:
            raise ValueError("Target output exceeds its bounded text contract")
        return value
    finally:connection.close()


def main():
    raw=sys.stdin.buffer.read(64_001)
    if len(raw)>64_000:raise ValueError()
    data=json.loads(raw)
    result=request(data["target"],data["payload"],data.get("token",""),data["timeout"])
    print(json.dumps(result,ensure_ascii=False))


if __name__=="__main__":
    try:main()
    except Exception:
        print('{"transportError":true}')
        raise SystemExit(2)
