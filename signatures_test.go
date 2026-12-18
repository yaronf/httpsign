package httpsign

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

var httpreq1 = `POST /foo?param=value&pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Content-Length: 18

{"hello": "world"}
`

var httpres1 = `HTTP/1.1 200 OK
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Content-Length: 18

{"hello": "world"}
`

var httpreq1pssMinimal = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig-b21=();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"
Signature: sig-b21=:d2pmTvmbncD3xQm8E9ZV2828BjQWGgiwAaw5bAkgibUopemLJcWDy/lkbbHAve4cRAtx31Iq786U7it++wgGxbtRxf8Udx7zFZsckzXaJMkA7ChG52eSkFxykJeNqsrWH5S+oxNFlD4dzVuwe8DhTSja8xxbR/Z2cOGdCbzR72rgFWhzx2VjBqJzsPLMIQKhO4DGezXehhWwE56YCE+O6c0mKZsfxVrogUvA4HELjVKWmAvtl6UnCh8jYzuVG5WSb/QEVPnP5TmcAnLH1g+s++v6d4s8m0gCw1fV5/SITLq9mhho8K3+7EPYTU8IU1bLhdxO5Nyt8C8ssinQ98Xw9Q==:

{"hello": "world"}
`

var httpreq1pssSelective = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig-b22=("@authority" "content-digest" "@query-param";name="Pet");created=1618884473;keyid="test-key-rsa-pss";tag="header-example"
Signature: sig-b22=:LjbtqUbfmvjj5C5kr1Ugj4PmLYvx9wVjZvD9GsTT4F7GrcQEdJzgI9qHxICagShLRiLMlAJjtq6N4CDfKtjvuJyE5qH7KT8UCMkSowOB4+ECxCmT8rtAmj/0PIXxi0A0nxKyB09RNrCQibbUjsLS/2YyFYXEu4TRJQzRw1rLEuEfY17SARYhpTlaqwZVtR8NV7+4UKkjqpcAoFqWFQh62s7Cl+H2fjBSpqfZUJcsIk4N6wiKYd4je2U/lankenQ99PZfB4jY3I5rSV2DSBVkSFsURIjYErOs0tFTQosMTAoxk//0RoKUqiYY8Bh0aaUEb0rQl3/XaVe4bXTugEjHSw==:

{"hello": "world"}
`

var httpreq1pssSelectiveBad = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Content-Length: 18
Signature-Input: sig1=("@authority" "content-type");created=1618884475;keyid="test-key-rsa-pss"
Signature: sig1=:badbadik+OtGmM/kFqENDf9Plm8AmPtqtC7C9a+zYSaxr58b/E6h81ghJS3PcH+m1asiMp8yvccnO/RfaexnqanVB3C72WRNZN7skPTJmUVmoIeqZncdP2mlfxlLP6UbkrgYsk91NS6nwkKC6RRgLhBFqzP42oq8D2336OiQPDAo/04SxZt4Wx9nDGuy2SfZJUhsJqZyEWRk4204x7YEB3VxDAAlVgGt8ewilWbIKKTOKp3ymUeQIwptqYwv0l8mN404PPzRBTpB7+HpClyK4CNp+SVv46+6sHMfJU4taz10s/NoYRmYCGXyadzYYDj0BYnFdERB6NblI/AOWFGl5Axhhmjg==:

{"hello": "world"}
`

var httpreq1pssFull = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig-b23=("date" "@method" "@path" "@query" "@authority" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-rsa-pss"
Signature: sig-b23=:bbN8oArOxYoyylQQUU6QYwrTuaxLwjAC9fbY2F6SVWvh0yBiMIRGOnMYwZ/5MR6fb0Kh1rIRASVxFkeGt683+qRpRRU5p2voTp768ZrCUb38K0fUxN0O0iC59DzYx8DFll5GmydPxSmme9v6ULbMFkl+V5B1TP/yPViV7KsLNmvKiLJH1pFkh/aYA2HXXZzNBXmIkoQoLd7YfW91kE9o/CCoC1xMy7JA1ipwvKvfrs65ldmlu9bpG6A9BmzhuzF8Eim5f8ui9eH8LZH896+QIF61ka39VBrohr9iyMUJpvRX2Zbhl5ZJzSRxpJyoEZAFL2FUo5fTIztsDZKEgM4cUA==:

{"hello": "world"}
`

var httpreq1ed25519 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"
Signature: sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:

{"hello": "world"}
`

var httpreq1p256 = `POST /foo?param=value&pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Content-Length: 18
Signature-Input: sig1=("content-type" "digest" "content-length");created=1618884475;keyid="test-key-ecc-p256"
Signature: sig1=:n8RKXkj0iseWDmC6PNSQ1GX2R9650v+lhbb6rTGoSrSSx18zmn6fPOtBx48/WffYLO0n1RHHf9scvNGAgGq52Q==:

{"hello": "world"}
`

var httpreq2 = `POST /foo?param=value&pet=dog&pet=snake&bar=baz HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Content-Length: 18

{"hello": "world"}
`

var httpres2 = `HTTP/1.1 200 OK
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Content-Length: 18

{"hello": "world"}
`

var httpreq3 = `POST /foo?param=value&pet=dog&pet=snake&bar=baz HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
@Method: GET
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Content-Length: 18

{"hello": "world"}
`

var httpres3 = `HTTP/1.1 200 OK
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=
Signature: sig7=:n8RKXkj0iseWDmC6PNSQ1GX2R9650v+lhbb6rTGoSrSSx18zmn6fPOtBx48/WffYLO0n1RHHf9scvNGAgGq52Q==:
Signature-Input: sig7=("content-type" "digest" "content-length");keyid="my-key"
Content-Length: 18

{"hello": "world"}
`

var httpres4 = `HTTP/1.1 200 OK
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Digest: sha-512=:mEWXIS7MaLRuGgxOBdODa3xqM1XdEvxoYhvlCFJ41QJgJc4GTsPp29l5oGX69wWdXymyU0rjJuahq4l5aGgfLQ==:
Content-Length: 23
Signature-Input: sig-b24=("@status" "content-type" "content-digest" "content-length");created=1618884473;keyid="test-key-ecc-p256"
Signature: sig-b24=:wNmSUAhwb5LxtOtOpNa6W5xj067m5hFrj0XQ4fvpaCLx0NKocgPquLgyahnzDnDAUy5eCdlYUEkLIj+32oiasw==:

{"message": "good dog"}
`

var httpreqtlsproxy = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: service.internal.example
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Length: 18
Client-Cert: :MIIBqDCCAU6gAwIBAgIBBzAKBggqhkjOPQQDAjA6MRswGQYDVQQKDBJMZXQncyBBdXRoZW50aWNhdGUxGzAZBgNVBAMMEkxBIEludGVybWVkaWF0ZSBDQTAeFw0yMDAxMTQyMjU1MzNaFw0yMTAxMjMyMjU1MzNaMA0xCzAJBgNVBAMMAkJDMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8YnXXfaUgmnMtOXU/IncWalRhebrXmckC8vdgJ1p5Be5F/3YC8OthxM4+k1M6aEAEFcGzkJiNy6J84y7uzo9M6NyMHAwCQYDVR0TBAIwADAfBgNVHSMEGDAWgBRm3WjLa38lbEYCuiCPct0ZaSED2DAOBgNVHQ8BAf8EBAMCBsAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwHQYDVR0RAQH/BBMwEYEPYmRjQGV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIBHda/r1vaL6G3VliL4/Di6YK0Q6bMjeSkC3dFCOOB8TAiEAx/kHSB4urmiZ0NX5r5XarmPk0wmuydBVoU4hBVZ1yhk=:
Signature-Input: ttrp=("@path" "@query" "@method" "@authority" "client-cert");created=1618884473;keyid="test-key-ecc-p256"
Signature: ttrp=:xVMHVpawaAC/0SbHrKRs9i8I3eOs5RtTMGCWXm/9nvZzoHsIg6Mce9315T6xoklyy0yzhD9ah4JHRwMLOgmizw==:

{"hello": "world"}`

var rsaPubKey = `
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAhAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsPBRrw
WEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsdJKFq
MGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd/QBwVW9OwNFhekro3RtlinV0a75jfZg
kne/YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKIlE0P
uKxI4T+HIaFpv8+rdV6eUgOrB2xeI1dSFFn/nnv5OoZJEIB+VmuKn3DCUcCZSFlQ
PSXSfBDiUGhwOw76WuSSsf1D4b/vLoJ10wIDAQAB
-----END RSA PUBLIC KEY-----
`

/*
var rsaPrvKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIEqAIBAAKCAQEAhAKYdtoeoy8zcAcR874L8cnZxKzAGwd7v36APp7Pv6Q2jdsP
BRrwWEBnez6d0UDKDwGbc6nxfEXAy5mbhgajzrw3MOEt8uA5txSKobBpKDeBLOsd
JKFqMGmXCQvEG7YemcxDTRPxAleIAgYYRjTSd/QBwVW9OwNFhekro3RtlinV0a75
jfZgkne/YiktSvLG34lw2zqXBDTC5NHROUqGTlML4PlNZS5Ri2U4aCNx2rUPRcKI
lE0PuKxI4T+HIaFpv8+rdV6eUgOrB2xeI1dSFFn/nnv5OoZJEIB+VmuKn3DCUcCZ
SFlQPSXSfBDiUGhwOw76WuSSsf1D4b/vLoJ10wIDAQABAoIBAG/JZuSWdoVHbi56
vjgCgkjg3lkO1KrO3nrdm6nrgA9P9qaPjxuKoWaKO1cBQlE1pSWp/cKncYgD5WxE
CpAnRUXG2pG4zdkzCYzAh1i+c34L6oZoHsirK6oNcEnHveydfzJL5934egm6p8DW
+m1RQ70yUt4uRc0YSor+q1LGJvGQHReF0WmJBZHrhz5e63Pq7lE0gIwuBqL8SMaA
yRXtK+JGxZpImTq+NHvEWWCu09SCq0r838ceQI55SvzmTkwqtC+8AT2zFviMZkKR
Qo6SPsrqItxZWRty2izawTF0Bf5S2VAx7O+6t3wBsQ1sLptoSgX3QblELY5asI0J
YFz7LJECgYkAsqeUJmqXE3LP8tYoIjMIAKiTm9o6psPlc8CrLI9CH0UbuaA2JCOM
cCNq8SyYbTqgnWlB9ZfcAm/cFpA8tYci9m5vYK8HNxQr+8FS3Qo8N9RJ8d0U5Csw
DzMYfRghAfUGwmlWj5hp1pQzAuhwbOXFtxKHVsMPhz1IBtF9Y8jvgqgYHLbmyiu1
mwJ5AL0pYF0G7x81prlARURwHo0Yf52kEw1dxpx+JXER7hQRWQki5/NsUEtv+8RT
qn2m6qte5DXLyn83b1qRscSdnCCwKtKWUug5q2ZbwVOCJCtmRwmnP131lWRYfj67
B/xJ1ZA6X3GEf4sNReNAtaucPEelgR2nsN0gKQKBiGoqHWbK1qYvBxX2X3kbPDkv
9C+celgZd2PW7aGYLCHq7nPbmfDV0yHcWjOhXZ8jRMjmANVR/eLQ2EfsRLdW69bn
f3ZD7JS1fwGnO3exGmHO3HZG+6AvberKYVYNHahNFEw5TsAcQWDLRpkGybBcxqZo
81YCqlqidwfeO5YtlO7etx1xLyqa2NsCeG9A86UjG+aeNnXEIDk1PDK+EuiThIUa
/2IxKzJKWl1BKr2d4xAfR0ZnEYuRrbeDQYgTImOlfW6/GuYIxKYgEKCFHFqJATAG
IxHrq1PDOiSwXd2GmVVYyEmhZnbcp8CxaEMQoevxAta0ssMK3w6UsDtvUvYvF22m
qQKBiD5GwESzsFPy3Ga0MvZpn3D6EJQLgsnrtUPZx+z2Ep2x0xc5orneB5fGyF1P
WtP+fG5Q6Dpdz3LRfm+KwBCWFKQjg7uTxcjerhBWEYPmEMKYwTJF5PBG9/ddvHLQ
EQeNC8fHGg4UXU8mhHnSBt3EA10qQJfRDs15M38eG2cYwB1PZpDHScDnDA0=
-----END RSA PRIVATE KEY-----`

*/

var rsaPubKey2 = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyD6Hrh5mV16s/jQngCF1
IfpzLuJTraeqJFlNESsvbeNMcA4dQjU/LMX2XA3vyF7nOyleTisdmzFZb9TLoC1H
UkcEBb1lkEh0ecm6Kz6wI6imKloeoDoASlXpIa6vr5dT3hcfek15SDBkOgbfEJoe
UFvQZrBfIWFQt/fekPsfgSPT9FNw1Chi3+crmnEck8j2Nwoxi44O4jaVNbHm+CVM
/FJH7jPjD9SY5UdC1rpmG3iBopnZDwEYWzDmH4yjYVNTb4Uvmwr+vbe2FEoLz3U1
+utEJ8RA03EEzAEkUVyp7wYpyvM/FWXbRCSwY/ZBSvRjrPgnW8C908k5GvC8QLSs
OQIDAQAB
-----END PUBLIC KEY-----
`

var rsaPrvKey2 = `-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDIPoeuHmZXXqz+
NCeAIXUh+nMu4lOtp6okWU0RKy9t40xwDh1CNT8sxfZcDe/IXuc7KV5OKx2bMVlv
1MugLUdSRwQFvWWQSHR5yborPrAjqKYqWh6gOgBKVekhrq+vl1PeFx96TXlIMGQ6
Bt8Qmh5QW9BmsF8hYVC3996Q+x+BI9P0U3DUKGLf5yuacRyTyPY3CjGLjg7iNpU1
seb4JUz8UkfuM+MP1JjlR0LWumYbeIGimdkPARhbMOYfjKNhU1NvhS+bCv69t7YU
SgvPdTX660QnxEDTcQTMASRRXKnvBinK8z8VZdtEJLBj9kFK9GOs+CdbwL3TyTka
8LxAtKw5AgMBAAECggEBAKcW9mSmXUN+bt/XaTaTtIfb0o1GsghvpZubIKG45WTO
jBPc0zFR+RtFPONnhbQu7MgDJvwXIidDsJuOdzN7VM4lEAgyGDOjIf4WBFDdiGDY
837XoEKW43Mj6NsARv1ASu1BYjTNvOwt5RQ+c5gI4k6vrmBhv5+88nvwSzmzMoCw
h3ZLz4DfyOoBu7dqlnw9EttZuW7k1SXXW/cC5Sh90j8gZmYlNN76O1LsiCxZowCj
Ys5Qdm5tcNuV8jK3XIFE4uYyBRHx5+haNjgKeM8n8IEEPYhzqcYIAYWGRHSkTvGy
DxAb8AJBwuFCsFQz0oXyzVd8Mqz8RbqC7N50LdncCWECgYEA9zE9u/x8r7/De25U
FcDDLt63qkqDmSn1PMkwf1DdOj734fYWd8Ay2R5E43NJMQalcR7Q7++O5KOQOFUl
mpd79U9LO3b9FE0vR8xG81wushKy3xhHQdB2ucKliGwcYvcfgjWUoD7aKfrlHmNA
olj1/21tJQGotEGg9NpiinJaiT0CgYEAz2ENkkEH3ZXtMKr3DXoqLNU+er4pHzm1
cRxzpCNqNwZBlv0pxeIo6izH4TIrBPdIqSApUpZ0N+NgA0bjj0527GATGkGDgo+b
TZFAhOhg7bfUyLsbgL/zycnyQwDWw2fo5ei9Bb2pPqfeQgrgYE+ag+ucJrhJNymv
3gG6Vmdwhq0CgYEAr6rwwl2Ghqdy1o7rdqIMk4x3Xa+iogBtZYtcyb2/2hrRsmVe
Ri/yctXOAw3038BnZmKN/VVzaQzL+xyXoqswzn5Raqr+46SOiymi6mOCU85yC5WH
XkA1f4HSfYbHDZWtcK1/N/oytE628Md8MWOjPqiXPgtVxvQ03I0uJlFqAckCgYB6
w/yxwTez0MaqkftRCiofglnLdfmIF7S28l3vJFwDmPuJM/PfxoPsJXhqczWOagmk
vXpY/uJsF3nGVtfuBUhXpISKfZAp4XPR1pQ4WgzPjY01C7c7X+clZRy616tL4J66
RC5qUJ35joz/0cqEmXtibz9wmJYXRuFq7uDtt6ygvQKBgQCMopIJCcH5+DmbXmyw
J8fxjxp8YpkEoFMtloaJ7lWHkiCUSWYCbGlvG1Nb1CoVqOuMffGXAZKAU9cw7YA2
cJQuDUjlA0haDD4W3IibLGbANw414qqpqRmo5kM6aMpnShGsvxpp/0+XKrfcwgiC
Ufa6y08wtZ/O7ZCBBbJTY90uqA==
-----END PRIVATE KEY-----
`
var rsaPSSPubKey = `
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2
+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+
oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq
gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W
Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4
aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI
2wIDAQAB
-----END PUBLIC KEY-----
`

// To generate the private key: openssl genpkey -algorithm RSA-PSS -outform PEM -out priv-op.key

var rsaPSSPrvKey = `-----BEGIN RSA PRIVATE KEY-----
MIIEvgIBADALBgkqhkiG9w0BAQoEggSqMIIEpgIBAAKCAQEAr4tmm3r20Wd/Pbqv
P1s2+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry5
3mm+oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7Oyr
FAHqgDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUA
AN5WUtzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw
9lq4aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oy
c6XI2wIDAQABAoIBAQCUB8ip+kJiiZVKF8AqfB/aUP0jTAqOQewK1kKJ/iQCXBCq
pbo360gvdt05H5VZ/RDVkEgO2k73VSsbulqezKs8RFs2tEmU+JgTI9MeQJPWcP6X
aKy6LIYs0E2cWgp8GADgoBs8llBq0UhX0KffglIeek3n7Z6Gt4YFge2TAcW2WbN4
XfK7lupFyo6HHyWRiYHMMARQXLJeOSdTn5aMBP0PO4bQyk5ORxTUSeOciPJUFktQ
HkvGbym7KryEfwH8Tks0L7WhzyP60PL3xS9FNOJi9m+zztwYIXGDQuKM2GDsITeD
2mI2oHoPMyAD0wdI7BwSVW18p1h+jgfc4dlexKYRAoGBAOVfuiEiOchGghV5vn5N
RDNscAFnpHj1QgMr6/UG05RTgmcLfVsI1I4bSkbrIuVKviGGf7atlkROALOG/xRx
DLadgBEeNyHL5lz6ihQaFJLVQ0u3U4SB67J0YtVO3R6lXcIjBDHuY8SjYJ7Ci6Z6
vuDcoaEujnlrtUhaMxvSfcUJAoGBAMPsCHXte1uWNAqYad2WdLjPDlKtQJK1diCm
rqmB2g8QE99hDOHItjDBEdpyFBKOIP+NpVtM2KLhRajjcL9Ph8jrID6XUqikQuVi
4J9FV2m42jXMuioTT13idAILanYg8D3idvy/3isDVkON0X3UAVKrgMEne0hJpkPL
FYqgetvDAoGBAKLQ6JZMbSe0pPIJkSamQhsehgL5Rs51iX4m1z7+sYFAJfhvN3Q/
OGIHDRp6HjMUcxHpHw7U+S1TETxePwKLnLKj6hw8jnX2/nZRgWHzgVcY+sPsReRx
NJVf+Cfh6yOtznfX00p+JWOXdSY8glSSHJwRAMog+hFGW1AYdt7w80XBAoGBAImR
NUugqapgaEA8TrFxkJmngXYaAqpA0iYRA7kv3S4QavPBUGtFJHBNULzitydkNtVZ
3w6hgce0h9YThTo/nKc+OZDZbgfN9s7cQ75x0PQCAO4fx2P91Q+mDzDUVTeG30mE
t2m3S0dGe47JiJxifV9P3wNBNrZGSIF3mrORBVNDAoGBAI0QKn2Iv7Sgo4T/XjND
dl2kZTXqGAk8dOhpUiw/HdM3OGWbhHj2NdCzBliOmPyQtAr770GITWvbAI+IRYyF
S7Fnk6ZVVVHsxjtaHy1uJGFlaZzKR4AGNaUTOJMs6NadzCmGPAxNQQOCqoUjn4XR
rOjr9w349JooGXhOxbu8nOxX
-----END RSA PRIVATE KEY-----
`

// Note: the private key from the draft is never used
var p256PubKey2 = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
-----END PUBLIC KEY-----
`

var ed25519PrvKey = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----`

// Workaround, from https://go.dev/play/p/fIz218Lj2L0. Credit: Ryan Castner.

var oidRsaPss = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
var oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}

func loadRSAPSSPrivateKey(pemEncodedPK string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemEncodedPK))
	if block == nil {
		return nil, fmt.Errorf("empty block")
	}

	// taken from crypto/x509/pkcs8.go
	type pkcs8 struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
		// optional attributes omitted.
	}
	var privKey pkcs8
	if _, err := asn1.Unmarshal(block.Bytes, &privKey); err != nil {
		return nil, err
	}

	if privKey.Algo.Algorithm.Equal(oidRsaPss) {
		rsaPrivKey, err := x509.ParsePKCS1PrivateKey(privKey.PrivateKey)
		if err == nil {
			return rsaPrivKey, nil
		}
	}

	return nil, fmt.Errorf("unknown algorithm")
}

// This will work for PSS when crypto/x509 implements PKCS8 RSA-PSS keys
func parseRsaPrivateKeyFromPemStr(pemString string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemString))
	if block == nil {
		return nil, fmt.Errorf("cannot decode PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return k.(*rsa.PrivateKey), nil
}

func parseRsaPublicKeyFromPemStr(pemString string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemString))
	if block == nil {
		return nil, fmt.Errorf("cannot decode PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return k.(*rsa.PublicKey), nil
}

func parseRsaPublicKey(pkey string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pkey))
	if block == nil {
		return nil, fmt.Errorf("cannot decode PEM")
	}
	k, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return k, nil
}

func parseECPublicKeyFromPemStr(pemString string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemString))
	if block == nil {
		return nil, fmt.Errorf("cannot decode PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return k.(*ecdsa.PublicKey), nil
}

func parseEdDSAPrivateKeyFromPemStr(pemEncodedPK string) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemEncodedPK))
	if block == nil {
		return nil, fmt.Errorf("empty block")
	}

	// taken from crypto/x509/pkcs8.go
	type pkcs8 struct {
		Version           int
		Algo              pkix.AlgorithmIdentifier
		SeedStructWrapper []byte
		// optional attributes omitted.
	}

	type seedInner []byte // This appears to be an openssl bug: the seed octet string is wrapped
	// inside another octet string

	var privKey pkcs8
	if _, err := asn1.Unmarshal(block.Bytes, &privKey); err != nil {
		return nil, err
	}

	if !privKey.Algo.Algorithm.Equal(oidEd25519) {
		return nil, fmt.Errorf("unknown algorithm")
	}

	var seed seedInner
	_, err := asn1.Unmarshal(privKey.SeedStructWrapper, &seed) // double trouble
	if err != nil {
		return nil, fmt.Errorf("could not unmarshal inner asn.1 octet string")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed is malformed")
	}
	prv := ed25519.NewKeyFromSeed(seed)
	return prv, nil
}

func TestSignRequest(t *testing.T) {
	type args struct {
		signatureName string
		signer        Signer
		req           *http.Request
	}
	tests := []struct {
		name    string
		args    args
		want    string
		want1   string
		wantErr bool
	}{
		{
			name: "test case B.2.5",
			args: args{
				signatureName: "sig-b25",
				signer: (func() Signer {
					config := NewSignConfig().SignAlg(false).setFakeCreated(1618884473).SetKeyID("test-shared-secret")
					fields := Headers("date", "@authority", "content-type")
					key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
					signer, _ := NewHMACSHA256Signer(key, config, fields)
					return *signer
				})(),
				req: readRequest(httpreq1),
			},
			want:    "sig-b25=(\"date\" \"@authority\" \"content-type\");created=1618884473;keyid=\"test-shared-secret\"",
			want1:   "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:",
			wantErr: false,
		},
		{
			name: "missing derived field",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
					fields := Headers("@authorityxx", "date", "content-type")
					key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
					signer, _ := NewHMACSHA256Signer(key, config, fields)
					return *signer
				})(),
				req: readRequest(httpreq1),
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
		{
			name: "missing header",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
					fields := Headers("@authority", "date-not-really", "content-type")
					key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
					signer, _ := NewHMACSHA256Signer(key, config, fields)
					return *signer
				})(),
				req: readRequest(httpreq1),
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
		{
			name: "sign request: nil request",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
					if err != nil {
						t.Errorf("cannot parse private key: %v", err)
					}
					config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-key-rsa-pss")
					fields := *NewFields()
					signer, _ := NewRSAPSSSigner(*prvKey, config, fields)
					return *signer
				})(),
				req: nil,
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
		{
			name: "sign request: malicious request",
			args: args{
				signatureName: "sig1",
				signer:        makeRSAPSSSigner(t, *NewSignConfig().SignAlg(false).setFakeCreated(1618884475), *NewFields()),
				req:           readRequest(httpreq3),
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
		{
			name: "sign request: empty sig name",
			args: args{
				signatureName: "",
				signer:        makeRSAPSSSigner(t, *NewSignConfig().SignAlg(false).setFakeCreated(1618884475), *NewFields()),
				req:           readRequest(httpreq1),
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
		{
			name: "sign request: missing required field",
			args: args{
				signatureName: "sig1",
				signer:        makeRSAPSSSigner(t, *NewSignConfig().SignAlg(false).setFakeCreated(1618884475), *NewFields().AddHeader("Missing")),
				req:           readRequest(httpreq1),
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1, err := SignRequest(tt.args.signatureName, tt.args.signer, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("SignRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("SignRequest() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("SignRequest() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func makeRSAPSSSigner(t *testing.T, config SignConfig, fields Fields) Signer {
	prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
	assert.NoError(t, err, "cannot parse private key")
	config.SetKeyID("test-key-rsa-pss")
	signer, _ := NewRSAPSSSigner(*prvKey, &config, fields)
	return *signer
}

func makeHMACSigner(config SignConfig, fields Fields) Signer {
	config.SetKeyID("test-key-hmac")
	signer, _ := NewHMACSHA256Signer(bytes.Repeat([]byte{0x33}, 64), &config, fields)
	return *signer
}

// Do not test for a particular signature: for non-deterministic methods
func TestSignRequestDiscardSig(t *testing.T) {
	type args struct {
		signatureName string
		signer        Signer
		req           *http.Request
	}
	tests := []struct {
		name    string
		args    args
		want    string
		want1   string
		wantErr bool
	}{
		{
			name: "test case B.2.1 (partial)", // note: sig params are not in the same order as in the spec
			args: args{
				signatureName: "sig-b21",
				signer: (func() Signer {
					config := NewSignConfig().SignAlg(false).
						setFakeCreated(1618884473).SetNonce("b3k2pp5k7z-50gnwp.yemd").SetKeyID("test-key-rsa-pss")
					fields := *NewFields()
					prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
					if err != nil {
						t.Errorf("cannot parse private key: %v", err)
					}
					signer, _ := NewRSAPSSSigner(*prvKey, config, fields)
					return *signer
				})(),
				req: readRequest(httpreq1),
			},
			want:    "sig-b21=();created=1618884473;nonce=\"b3k2pp5k7z-50gnwp.yemd\";keyid=\"test-key-rsa-pss\"",
			want1:   "",
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1, err := SignRequest(tt.args.signatureName, tt.args.signer, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("SignRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("SignRequest() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 && tt.want1 != "" { // some signatures are non-deterministic
				t.Errorf("SignRequest() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func readRequest(s string) *http.Request {
	in := strings.NewReader(s)
	req, err := http.ReadRequest(bufio.NewReader(in))
	_ = err
	return req
}

func readRequestChunked(s string) *http.Request {
	// Go replaces \n by CRLF automatically, but not for chunked encodings, so we do it manually
	// We can't do this simple substitution by default because it would change message bodies
	// For more details, see https://github.com/golang/go/issues/56835
	in := strings.NewReader(strings.ReplaceAll(s, "\n", "\r\n"))
	req, err := http.ReadRequest(bufio.NewReader(in))
	_ = err
	return req
}

func readResponse(s string) *http.Response {
	in := strings.NewReader(strings.ReplaceAll(s, "\n", "\r\n"))
	res, err := http.ReadResponse(bufio.NewReader(in), nil)
	_ = err
	return res
}

func TestSignAndVerifyHMAC(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	err = VerifyRequest(signatureName, *verifier, req)
	assert.NoError(t, err, "verification error")
}

// Same as TestSignAndVerifyHMAC but using Message
func TestMessageSignAndVerifyHMAC(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	assert.NoError(t, err, "verification error")
}

func TestSignAndVerifyHMACNoHeader(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(longReq1)
	_, sig, err := SignRequest(signatureName, *signer, req)
	assert.NoError(t, err, "failed to sign")
	req.Header.Add("Signature", sig)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	err = VerifyRequest(signatureName, *verifier, req)
	assert.Error(t, err, "verification should fail, header not found")

	req = readRequest(longReq1)
	sigInput, _, err := SignRequest(signatureName, *signer, req)
	assert.NoError(t, err, "failed to sign")
	req.Header.Add("Signature-Input", sigInput)
	verifier, err = NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	err = VerifyRequest(signatureName, *verifier, req)
	assert.Error(t, err, "verification should fail, header not found")
}

// Same as TestSignAndVerifyHMACNoHeader but using Message
func TestMessageSignAndVerifyHMACNoHeader(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(longReq1)
	_, sig, err := SignRequest(signatureName, *signer, req)
	assert.NoError(t, err, "failed to sign")
	req.Header.Add("Signature", sig)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	err = VerifyRequest(signatureName, *verifier, req)
	assert.Error(t, err, "verification should fail, header not found")

	req = readRequest(longReq1)
	sigInput, _, err := SignRequest(signatureName, *signer, req)
	assert.NoError(t, err, "failed to sign")
	req.Header.Add("Signature-Input", sigInput)
	verifier, err = NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	assert.Error(t, err, "verification should fail, header not found")
}

func TestSignAndVerifyHMACBad(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	badkey := append(key, byte(0x77))
	verifier, err := NewHMACSHA256Verifier(badkey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	err = VerifyRequest(signatureName, *verifier, req)
	assert.Error(t, err, "verification should have failed")
}

// Same as TestSignAndVerifyHMACBad but using Message
func TestMessageSignAndVerifyHMACBad(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	badkey := append(key, byte(0x77))
	verifier, err := NewHMACSHA256Verifier(badkey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	assert.NoError(t, err, "could not generate Verifier")
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	assert.Error(t, err, "verification should have failed")
}

func TestCreated(t *testing.T) {
	testOnceWithConfig := func(t *testing.T, createdTime int64, verifyConfig *VerifyConfig, wantSuccess bool) {
		fields := Headers("@status", "date", "content-type")
		signatureName := "sigres"
		key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
		signConfig := NewSignConfig().SignCreated(true).setFakeCreated(createdTime).SetKeyID("test-shared-secret")
		signer, _ := NewHMACSHA256Signer(key, signConfig, fields)
		res := readResponse(httpres2)
		nowStr := time.Now().UTC().Format(http.TimeFormat)
		res.Header.Set("Date", nowStr)
		sigInput, sig, _ := SignResponse(signatureName, *signer, res, nil)

		res2 := readResponse(httpres2)
		res2.Header.Set("Date", nowStr)
		res2.Header.Add("Signature", sig)
		res2.Header.Add("Signature-Input", sigInput)
		verifier, err := NewHMACSHA256Verifier(key, verifyConfig, fields)
		if err != nil {
			t.Errorf("could not generate Verifier: %s", err)
		}
		err = VerifyResponse(signatureName, *verifier, res2, nil)

		if wantSuccess && err != nil {
			t.Errorf("verification error: %s", err)
		}
		if !wantSuccess && err == nil {
			t.Errorf("expected verification to fail")
		}
	}
	testOnce := func(t *testing.T, createdTime int64, wantSuccess bool) {
		testOnceWithConfig(t, createdTime, nil, wantSuccess)
	}
	now := time.Now().Unix() // the window is in ms, but "created" granularity is in sec!
	testInWindow := func(t *testing.T) { testOnce(t, now, true) }
	testOlder := func(t *testing.T) { testOnce(t, now-20_000, false) }
	testNewer := func(t *testing.T) { testOnce(t, now+3_000, false) }
	testOldWindow1 := func(t *testing.T) {
		testOnceWithConfig(t, now-20_000, NewVerifyConfig().SetNotOlderThan(19_000*time.Second), false)
	}
	testOldWindow2 := func(t *testing.T) {
		testOnceWithConfig(t, now-20_000, NewVerifyConfig().SetNotOlderThan(21_000*time.Second), true)
	}
	testNewWindow1 := func(t *testing.T) {
		testOnceWithConfig(t, now+15_000, NewVerifyConfig().SetNotNewerThan(16_000*time.Second), true)
	}
	testNewWindow2 := func(t *testing.T) {
		testOnceWithConfig(t, now+15_000, NewVerifyConfig().SetNotNewerThan(14_000*time.Second), false)
	}
	testDate := func(t *testing.T) {
		testOnceWithConfig(t, now, NewVerifyConfig().SetVerifyDateWithin(100*time.Millisecond), true)
	}
	testDateFail := func(t *testing.T) {
		testOnceWithConfig(t, now, NewVerifyConfig().SetVerifyCreated(false).SetVerifyDateWithin(100*time.Millisecond), false)
	}
	t.Run("in window", testInWindow)
	t.Run("older", testOlder)
	t.Run("newer", testNewer)
	t.Run("older, smaller than window", testOldWindow1)
	t.Run("older, larger than window", testOldWindow2)
	t.Run("newer, smaller than window", testNewWindow1)
	t.Run("newer, larger than window", testNewWindow2)
	t.Run("verify Date header within window", testDate)
	t.Run("verify logic requires to verify Created", testDateFail)
}

func TestVerifyDateWithin(t *testing.T) {
	now := time.Now().Unix()
	fields := Headers("@status", "date", "content-type")
	signatureName := "sigres"
	key, err := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	if err != nil {
		t.Fatal(err)
	}
	signConfig := NewSignConfig().SignCreated(true).setFakeCreated(now).SetKeyID("test-shared-secret")
	signer, err := NewHMACSHA256Signer(key, signConfig, fields)
	if err != nil {
		t.Fatal(err)
	}
	res := readResponse(httpres2)
	alignedDate := time.Unix(now, 0).UTC().Format(http.TimeFormat)
	res.Header.Set("Date", alignedDate)
	sigInput, sig, err := SignResponse(signatureName, *signer, res, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifyConfig := NewVerifyConfig().SetVerifyDateWithin(time.Minute)

	t.Run("aligned Date passes", func(t *testing.T) {
		res2 := readResponse(httpres2)
		res2.Header.Set("Date", alignedDate)
		res2.Header.Add("Signature", sig)
		res2.Header.Add("Signature-Input", sigInput)
		verifier, err := NewHMACSHA256Verifier(key, verifyConfig, fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyResponse(signatureName, *verifier, res2, nil); err != nil {
			t.Errorf("verification error: %s", err)
		}
	})

	t.Run("misaligned Date fails", func(t *testing.T) {
		res2 := readResponse(httpres2)
		res2.Header.Set("Date", time.Unix(now-3600, 0).UTC().Format(http.TimeFormat))
		res2.Header.Add("Signature", sig)
		res2.Header.Add("Signature-Input", sigInput)
		verifier, err := NewHMACSHA256Verifier(key, verifyConfig, fields)
		if err != nil {
			t.Fatal(err)
		}
		err = VerifyResponse(signatureName, *verifier, res2, nil)
		if err == nil {
			t.Fatal("expected verification to fail")
		}
		assert.Contains(t, err.Error(), "Date header")
	})
}

func TestGetRawHeaderEmptyValues(t *testing.T) {
	msg := &parsedMessage{headers: http.Header{"x-custom": {}}}
	_, err := msg.getRawHeader("x-custom", false)
	if err == nil {
		t.Fatal("expected error for header with no values")
	}
}

func TestSignRequestNilSignerConfig(t *testing.T) {
	_, _, err := SignRequest("sig1", Signer{fields: *NewFields()}, readRequest(httpreq1))
	if err == nil {
		t.Fatal("expected error")
	}
	assert.Contains(t, err.Error(), "nil signer config")
}

func TestVerifyRequestNilVerifierConfig(t *testing.T) {
	err := VerifyRequest("sig1", Verifier{fields: *NewFields()}, readRequest(httpreq1))
	if err == nil {
		t.Fatal("expected error")
	}
	assert.Contains(t, err.Error(), "nil verifier config")
}

// Same as TestCreated but using Message
func TestMessageCreated(t *testing.T) {
	testOnceWithConfig := func(t *testing.T, createdTime int64, verifyConfig *VerifyConfig, wantSuccess bool) {
		fields := Headers("@status", "date", "content-type")
		signatureName := "sigres"
		key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
		signConfig := NewSignConfig().SignCreated(true).setFakeCreated(createdTime).SetKeyID("test-shared-secret")
		signer, _ := NewHMACSHA256Signer(key, signConfig, fields)
		res := readResponse(httpres2)
		nowStr := time.Now().UTC().Format(http.TimeFormat)
		res.Header.Set("Date", nowStr)
		sigInput, sig, _ := SignResponse(signatureName, *signer, res, nil)

		res2 := readResponse(httpres2)
		res2.Header.Set("Date", nowStr)
		res2.Header.Add("Signature", sig)
		res2.Header.Add("Signature-Input", sigInput)
		verifier, err := NewHMACSHA256Verifier(key, verifyConfig, fields)
		if err != nil {
			t.Errorf("could not generate Verifier: %s", err)
		}
		msg, err := NewMessage(NewMessageConfig().WithResponse(res2, nil))
		if err != nil {
			t.Errorf("could not create Message: %s", err)
		}
		_, err = msg.Verify(signatureName, *verifier)

		if wantSuccess && err != nil {
			t.Errorf("verification error: %s", err)
		}
		if !wantSuccess && err == nil {
			t.Errorf("expected verification to fail")
		}
	}
	testOnce := func(t *testing.T, createdTime int64, wantSuccess bool) {
		testOnceWithConfig(t, createdTime, nil, wantSuccess)
	}
	now := time.Now().Unix() // the window is in ms, but "created" granularity is in sec!
	testInWindow := func(t *testing.T) { testOnce(t, now, true) }
	testOlder := func(t *testing.T) { testOnce(t, now-20_000, false) }
	testNewer := func(t *testing.T) { testOnce(t, now+3_000, false) }
	testOldWindow1 := func(t *testing.T) {
		testOnceWithConfig(t, now-20_000, NewVerifyConfig().SetNotOlderThan(19_000*time.Second), false)
	}
	testOldWindow2 := func(t *testing.T) {
		testOnceWithConfig(t, now-20_000, NewVerifyConfig().SetNotOlderThan(21_000*time.Second), true)
	}
	testNewWindow1 := func(t *testing.T) {
		testOnceWithConfig(t, now+15_000, NewVerifyConfig().SetNotNewerThan(16_000*time.Second), true)
	}
	testNewWindow2 := func(t *testing.T) {
		testOnceWithConfig(t, now+15_000, NewVerifyConfig().SetNotNewerThan(14_000*time.Second), false)
	}
	testDate := func(t *testing.T) {
		testOnceWithConfig(t, now, NewVerifyConfig().SetVerifyDateWithin(100*time.Millisecond), true)
	}
	testDateFail := func(t *testing.T) {
		testOnceWithConfig(t, now, NewVerifyConfig().SetVerifyCreated(false).SetVerifyDateWithin(100*time.Millisecond), false)
	}
	t.Run("in window", testInWindow)
	t.Run("older", testOlder)
	t.Run("newer", testNewer)
	t.Run("older, smaller than window", testOldWindow1)
	t.Run("older, larger than window", testOldWindow2)
	t.Run("newer, smaller than window", testNewWindow1)
	t.Run("newer, larger than window", testNewWindow2)
	t.Run("verify Date header within window", testDate)
	t.Run("verify logic requires to verify Created", testDateFail)
}

func TestSignAndVerifyResponseHMAC(t *testing.T) {
	fields := Headers("@status", "date", "content-type")
	signatureName := "sigres"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	config := NewSignConfig().SetExpires(999).SetKeyID("test-shared-secret") // should have expired long ago (but will be ignored by verifier)
	signer, _ := NewHMACSHA256Signer(key, config, fields)                    // default config
	res := readResponse(httpres2)
	sigInput, sig, _ := SignResponse(signatureName, *signer, res, nil)

	res2 := readResponse(httpres2)
	res2.Header.Add("Signature", sig)
	res2.Header.Add("Signature-Input", sigInput)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetRejectExpired(false).SetKeyID("test-shared-secret"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyResponse(signatureName, *verifier, res2, nil)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestSignAndVerifyResponseHMAC but using Message
func TestMessageSignAndVerifyResponseHMAC(t *testing.T) {
	fields := Headers("@status", "date", "content-type")
	signatureName := "sigres"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	config := NewSignConfig().SetExpires(999).SetKeyID("test-shared-secret") // should have expired long ago (but will be ignored by verifier)
	signer, _ := NewHMACSHA256Signer(key, config, fields)                    // default config
	res := readResponse(httpres2)
	sigInput, sig, _ := SignResponse(signatureName, *signer, res, nil)

	res2 := readResponse(httpres2)
	res2.Header.Add("Signature", sig)
	res2.Header.Add("Signature-Input", sigInput)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetRejectExpired(false).SetKeyID("test-shared-secret"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithResponse(res2, nil))
	if err != nil {
		t.Errorf("could not create Message: %s", err)
	}
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

func TestExpiresAfterCalculation(t *testing.T) {
	fields := Headers("@status", "date", "content-type")
	signatureName := "sigres"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	config := NewSignConfig().SetExpiresAfter(60).setFakeCreated(1000).SetKeyID("test-shared-secret")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	res := readResponse(httpres2)
	sigInput, _, err := SignResponse(signatureName, *signer, res, nil)
	if err != nil {
		t.Fatalf("SignResponse failed: %s", err)
	}
	// expires should be fakeCreated + expiresAfter = 1000 + 60 = 1060
	if !strings.Contains(sigInput, "expires=1060") {
		t.Errorf("expected expires=1060 in signature input, got: %s", sigInput)
	}
}

func TestExpiresAndExpiresAfterConflict(t *testing.T) {
	fields := Headers("@status", "date", "content-type")
	signatureName := "sigres"
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	config := NewSignConfig().SetExpires(2000).SetExpiresAfter(60).SetKeyID("test-shared-secret")
	signer, _ := NewHMACSHA256Signer(key, config, fields)
	res := readResponse(httpres2)
	_, _, err := SignResponse(signatureName, *signer, res, nil)
	if err == nil {
		t.Errorf("expected error when both SetExpires and SetExpiresAfter are set")
	}
}

func TestSignAndVerifyRSAPSS(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-key-rsa-pss")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
	if err != nil {
		t.Errorf("cannot read private key")
	}
	signer, _ := NewRSAPSSSigner(*prvKey, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
	if err != nil {
		t.Errorf("cannot read public key: %v", err)
	}
	verifier, err := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyRequest(signatureName, *verifier, req)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestSignAndVerifyRSAPSS but using Message
func TestMessageSignAndVerifyRSAPSS(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-key-rsa-pss")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
	if err != nil {
		t.Errorf("cannot read private key")
	}
	signer, _ := NewRSAPSSSigner(*prvKey, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
	if err != nil {
		t.Errorf("cannot read public key: %v", err)
	}
	verifier, err := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// TestRSAPSSSaltLength verifies that RSA-PSS signatures use the correct salt length
// (64 bytes for SHA-512) as required by RFC 9421 Section 3.3.1
func TestRSAPSSSaltLength(t *testing.T) {
	prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
	if err != nil {
		t.Fatalf("cannot read private key: %v", err)
	}
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
	if err != nil {
		t.Fatalf("cannot read public key: %v", err)
	}

	config := NewSignConfig().SetKeyID("test-key-rsa-pss")
	fields := Headers("@authority", "date")
	signer, err := NewRSAPSSSigner(*prvKey, config, fields)
	assert.NoError(t, err, "failed to create signer")

	// Use the internal sign method directly on test data
	testData := []byte("test signature base for salt length verification")
	sigBytes, err := signer.sign(testData)
	assert.NoError(t, err, "signing failed")

	// Hash the test data
	hashed := sha512.Sum512(testData)

	// Verify with explicit PSSSaltLengthEqualsHash (64 bytes for SHA-512)
	// If this succeeds, it proves our signer uses the correct salt length per RFC 9421
	opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
	err = rsa.VerifyPSS(pubKey, crypto.SHA512, hashed[:], sigBytes, opts)
	assert.NoError(t, err, "signature should verify with 64-byte salt (PSSSaltLengthEqualsHash)")

	// Also verify that it would fail with wrong salt length expectation (e.g., 32 bytes)
	optsWrong := &rsa.PSSOptions{SaltLength: 32}
	err = rsa.VerifyPSS(pubKey, crypto.SHA512, hashed[:], sigBytes, optsWrong)
	assert.Error(t, err, "signature should NOT verify with wrong salt length (32 bytes)")

	// Verify with PSSSaltLengthAuto should also work (it auto-detects)
	err = rsa.VerifyPSS(pubKey, crypto.SHA512, hashed[:], sigBytes, nil)
	assert.NoError(t, err, "signature should verify with auto-detect (nil options)")
}

// TestRSAPSSBackwardsCompatibility verifies that old signatures (created with PSSSaltLengthAuto,
// ~190 bytes of salt) can still be verified by the current verifier
func TestRSAPSSBackwardsCompatibility(t *testing.T) {
	prvKey, err := loadRSAPSSPrivateKey(rsaPSSPrvKey)
	if err != nil {
		t.Fatalf("cannot read private key: %v", err)
	}
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
	if err != nil {
		t.Fatalf("cannot read public key: %v", err)
	}

	// Simulate an "old" signature created with PSSSaltLengthAuto (maximum salt, ~190 bytes)
	testData := []byte("test signature base for backwards compatibility")
	hashed := sha512.Sum512(testData)
	
	// Create a signature with PSSSaltLengthAuto (old behavior)
	optsOld := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}
	oldSig, err := rsa.SignPSS(rand.Reader, prvKey, crypto.SHA512, hashed[:], optsOld)
	assert.NoError(t, err, "old-style signing should work")

	// Create a verifier using the current implementation
	config := NewVerifyConfig().SetKeyID("test-key-rsa-pss")
	fields := Headers("@authority", "date")
	verifier, err := NewRSAPSSVerifier(*pubKey, config, fields)
	assert.NoError(t, err, "failed to create verifier")

	// Verify the old signature using the verifier's internal method
	// The verifier should accept it because it uses nil options (auto-detect)
	success, err := verifier.verify(testData, oldSig)
	assert.NoError(t, err, "old signature (with max salt ~190 bytes) should still verify")
	assert.True(t, success, "verification should succeed")

	// Also test with direct VerifyPSS using nil (auto-detect) - this is what the verifier uses
	err = rsa.VerifyPSS(pubKey, crypto.SHA512, hashed[:], oldSig, nil)
	assert.NoError(t, err, "old signature should verify with auto-detect (nil options)")
}

func TestSignAndVerifyRSA(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-key-rsa")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	prvKey, err := parseRsaPrivateKeyFromPemStr(rsaPrvKey2)
	if err != nil {
		t.Errorf("cannot read private key")
	}
	signer, _ := NewRSASigner(*prvKey, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPubKey2)
	if err != nil {
		t.Errorf("cannot read public key: %v", err)
	}
	verifier, err := NewRSAVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyRequest(signatureName, *verifier, req)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestSignAndVerifyRSA but using Message
func TestMessageSignAndVerifyRSA(t *testing.T) {
	config := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-key-rsa")
	fields := Headers("@authority", "date", "content-type")
	signatureName := "sig1"
	prvKey, err := parseRsaPrivateKeyFromPemStr(rsaPrvKey2)
	if err != nil {
		t.Errorf("cannot read private key")
	}
	signer, _ := NewRSASigner(*prvKey, config, fields)
	req := readRequest(httpreq1)
	sigInput, sig, _ := SignRequest(signatureName, *signer, req)
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPubKey2)
	if err != nil {
		t.Errorf("cannot read public key: %v", err)
	}
	verifier, err := NewRSAVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

func TestSignAndVerifyP256(t *testing.T) {
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-p256")
	signatureName := "sig1"
	prvKey, pubKey, err := genP256KeyPair()
	if err != nil {
		t.Errorf("cannot generate P-256 keypair")
	}
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer, _ := NewP256Signer(*prvKey, config, fields)
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-p256"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyRequest(signatureName, *verifier, req)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestMessageSignAndVerifyP256 but using Message
func TestMessageSignAndVerifyP256(t *testing.T) {
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-p256")
	signatureName := "sig1"
	prvKey, pubKey, err := genP256KeyPair()
	if err != nil {
		t.Errorf("cannot generate P-256 keypair")
	}
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer, _ := NewP256Signer(*prvKey, config, fields)
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-p256"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

func TestSignAndVerifyP384(t *testing.T) {
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-p384")
	signatureName := "sig1"
	prvKey, pubKey, err := genP384KeyPair()
	if err != nil {
		t.Errorf("cannot generate P-384 keypair")
	}
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer, _ := NewP384Signer(*prvKey, config, fields)
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewP384Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-p384"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyRequest(signatureName, *verifier, req)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestSignAndVerifyP384 but using Message
func TestMessageSignAndVerifyP384(t *testing.T) {
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-p384")
	signatureName := "sig1"
	prvKey, pubKey, err := genP384KeyPair()
	if err != nil {
		t.Errorf("cannot generate P-384 keypair")
	}
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer, _ := NewP384Signer(*prvKey, config, fields)
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewP384Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-p384"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

func TestSignAndVerifyEdDSA(t *testing.T) {
	pubKey1, prvKey1, err := ed25519.GenerateKey(nil) // Need some tweaking for RFC 8032 keys, see package doc
	if err != nil {
		t.Errorf("cannot generate keypair: %s", err)
	}
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-ed25519")
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer1, _ := NewEd25519Signer(prvKey1, config, fields)

	signAndVerifyEdDSA(t, signer1, pubKey1, fields)

	seed2 := make([]byte, ed25519.SeedSize)
	_, err = rand.Read(seed2)
	if err != nil {
		t.Errorf("rand failed?")
	}
	config.SetKeyID("test-key-ed25519")
	prvKey2 := ed25519.NewKeyFromSeed(seed2)
	pubKey2 := prvKey2.Public().(ed25519.PublicKey)

	signer2, _ := NewEd25519SignerFromSeed(seed2, config, fields)

	signAndVerifyEdDSA(t, signer2, pubKey2, fields)
}

func signAndVerifyEdDSA(t *testing.T, signer *Signer, pubKey ed25519.PublicKey, fields Fields) {
	signatureName := "sig1"
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ed25519"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	err = VerifyRequest(signatureName, *verifier, req)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

// Same as TestSignAndVerifyEdDSA but using Message
func TestMessageSignAndVerifyEdDSA(t *testing.T) {
	pubKey1, prvKey1, err := ed25519.GenerateKey(nil) // Need some tweaking for RFC 8032 keys, see package doc
	if err != nil {
		t.Errorf("cannot generate keypair: %s", err)
	}
	config := NewSignConfig().setFakeCreated(1618884475).SetKeyID("test-key-ed25519")
	fields := *NewFields().AddHeader("@method").AddHeader("Date").AddHeader("Content-Type").AddQueryParam("bar")
	signer1, _ := NewEd25519Signer(prvKey1, config, fields)

	messageSignAndVerifyEdDSA(t, signer1, pubKey1, fields)

	seed2 := make([]byte, ed25519.SeedSize)
	_, err = rand.Read(seed2)
	if err != nil {
		t.Errorf("rand failed?")
	}
	config.SetKeyID("test-key-ed25519")
	prvKey2 := ed25519.NewKeyFromSeed(seed2)
	pubKey2 := prvKey2.Public().(ed25519.PublicKey)

	signer2, _ := NewEd25519SignerFromSeed(seed2, config, fields)

	messageSignAndVerifyEdDSA(t, signer2, pubKey2, fields)
}

func messageSignAndVerifyEdDSA(t *testing.T, signer *Signer, pubKey ed25519.PublicKey, fields Fields) {
	signatureName := "sig1"
	req := readRequest(httpreq2)
	sigInput, sig, err := SignRequest(signatureName, *signer, req)
	if err != nil {
		t.Errorf("signature failed: %v", err)
	}
	req.Header.Add("Signature", sig)
	req.Header.Add("Signature-Input", sigInput)
	verifier, err := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ed25519"), fields)
	if err != nil {
		t.Errorf("could not generate Verifier: %s", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify(signatureName, *verifier)
	if err != nil {
		t.Errorf("verification error: %s", err)
	}
}

func TestSignResponse(t *testing.T) {
	type args struct {
		signatureName string
		signer        Signer
		res           *http.Response
	}
	tests := []struct {
		name    string
		args    args
		want    string
		want1   string
		wantErr bool
	}{
		{
			name: "test response with HMAC",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
					signer, _ := NewHMACSHA256Signer(key, NewSignConfig().setFakeCreated(1618889999).
						SetKeyID("test-shared-secret"), Headers("@status", "date", "content-type"))
					return *signer
				})(),
				res: readResponse(httpres1),
			},
			want:    "sig1=(\"@status\" \"date\" \"content-type\");created=1618889999;alg=\"hmac-sha256\";keyid=\"test-shared-secret\"",
			want1:   "sig1=:5s7SCXZBsy7g/xqoFjVy+WWvWi4bb3G7bQoE+blEyz4=:",
			wantErr: false,
		},
		{
			name: "test response with HMAC: nil response",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
					signer, _ := NewHMACSHA256Signer(key, NewSignConfig().setFakeCreated(1618889999).SetKeyID("test-shared-secret"), Headers(

						"@status", "date", "content-type",
					))
					return *signer
				})(),
				res: nil,
			},
			want:    "",
			want1:   "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, got1, err := SignResponse(tt.args.signatureName, tt.args.signer, tt.args.res, nil)
			if (err != nil) != tt.wantErr {
				t.Errorf("SignResponse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("SignResponse() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("SignResponse() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestVerifyRequest(t *testing.T) {
	type args struct {
		signatureName string
		verifier      Verifier
		req           *http.Request
	}
	tests := []struct {
		name    string
		args    args
		want    bool
		wantErr bool
	}{
		{
			name: "test case B.2.1",
			args: args{
				signatureName: "sig-b21",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields()),
				req:           readRequest(httpreq1pssMinimal),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.2",
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.3",
			args: args{
				signatureName: "sig-b23",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssFull),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.6",
			args: args{
				signatureName: "sig-b26",
				verifier: (func() Verifier {
					prvKey, err := parseEdDSAPrivateKeyFromPemStr(ed25519PrvKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					pubKey := prvKey.Public().(ed25519.PublicKey)
					verifier, _ := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ed25519"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1ed25519),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.3", // TLS-terminating proxy
			args: args{
				signatureName: "ttrp",
				verifier: (func() Verifier {
					pubKey, _ := parseECPublicKeyFromPemStr(p256PubKey2)
					verifier, _ := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreqtlsproxy),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "verify bad sig (not base64)",
			args: args{
				signatureName: "sig1",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields()),
				req:           readRequest(httpreq1pssSelectiveBad),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "missing fields",
			args: args{
				signatureName: "sig1",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields().AddQueryParam("missing")),
				req:           readRequest(httpreq1pssMinimal),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "bad keyID",
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("bad-key-id"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "keyID not verified", // this is NOT a failure
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().
						SetVerifyCreated(false), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "missing keyid rejected when SetKeyID configured",
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), *NewFields())
					return *verifier
				})(),
				req: (func() *http.Request {
					req := readRequest(httpreq1pssSelective)
					req.Header.Del("Signature-Input")
					req.Header.Del("Signature")
					prvKey, _ := loadRSAPSSPrivateKey(rsaPSSPrvKey)
					signConfig := NewSignConfig().SignAlg(false).setFakeCreated(1618884473).SetTag("header-example")
					// Intentionally omit SetKeyID so signature has no keyid parameter
					fields := *NewFields().AddHeaders("@authority", "content-digest").AddQueryParam("Pet")
					signer, _ := NewRSAPSSSigner(*prvKey, signConfig, fields)
					sigInput, sig, _ := SignRequest("sig-b22", *signer, req)
					req.Header.Set("Signature-Input", sigInput)
					req.Header.Set("Signature", sig)
					return req
				})(),
			},
			want:    false,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyRequest(tt.args.signatureName, tt.args.verifier, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("VerifyRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

// Same as TestVerifyRequest but using Message
func TestMessageVerifyRequest(t *testing.T) {
	type args struct {
		signatureName string
		verifier      Verifier
		req           *http.Request
	}
	tests := []struct {
		name    string
		args    args
		want    bool
		wantErr bool
	}{
		{
			name: "test case B.2.1",
			args: args{
				signatureName: "sig-b21",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields()),
				req:           readRequest(httpreq1pssMinimal),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.2",
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.3",
			args: args{
				signatureName: "sig-b23",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssFull),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.2.6",
			args: args{
				signatureName: "sig-b26",
				verifier: (func() Verifier {
					prvKey, err := parseEdDSAPrivateKeyFromPemStr(ed25519PrvKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					pubKey := prvKey.Public().(ed25519.PublicKey)
					verifier, _ := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ed25519"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1ed25519),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "test case B.3", // TLS-terminating proxy
			args: args{
				signatureName: "ttrp",
				verifier: (func() Verifier {
					pubKey, _ := parseECPublicKeyFromPemStr(p256PubKey2)
					verifier, _ := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreqtlsproxy),
			},
			want:    true,
			wantErr: false,
		},
		{
			name: "verify bad sig (not base64)",
			args: args{
				signatureName: "sig1",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields()),
				req:           readRequest(httpreq1pssSelectiveBad),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "missing fields",
			args: args{
				signatureName: "sig1",
				verifier:      makeRSAVerifier(t, "test-key-rsa-pss", *NewFields().AddQueryParam("missing")),
				req:           readRequest(httpreq1pssMinimal),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "bad keyID",
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("bad-key-id"), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    false,
			wantErr: true,
		},
		{
			name: "keyID not verified", // this is NOT a failure
			args: args{
				signatureName: "sig-b22",
				verifier: (func() Verifier {
					pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().
						SetVerifyCreated(false), *NewFields())
					return *verifier
				})(),
				req: readRequest(httpreq1pssSelective),
			},
			want:    true,
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := NewMessage(NewMessageConfig().WithRequest(tt.args.req))
			assert.NoError(t, err, "could not create Message")
			_, err = msg.Verify(tt.args.signatureName, tt.args.verifier)
			if (err != nil) != tt.wantErr {
				t.Errorf("VerifyRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
		})
	}
}

type failer interface {
	Errorf(format string, args ...any)
}

func makeRSAVerifier(f failer, keyID string, fields Fields) Verifier {
	return (func() Verifier {
		pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
		if err != nil {
			f.Errorf("cannot parse public key: %v", err)
		}
		verifier, _ := NewRSAPSSVerifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID(keyID), fields)
		return *verifier
	})()
}

func TestRequestDetails(t *testing.T) {
	type args struct {
		signatureName string
		req           *http.Request
	}
	tests := []struct {
		name        string
		args        args
		wantKeyID   *string
		wantAlg     string
		wantErr     bool
	}{
		{
			name: "happy path",
			args: args{
				signatureName: "sig1",
				req:           readRequest(httpreq1p256),
			},
			wantKeyID: strPtr("test-key-ecc-p256"),
			wantAlg:   "",
			wantErr:   false,
		},
		{
			name: "keyid absent returns nil",
			args: args{
				signatureName: "sig-b22",
				req: (func() *http.Request {
					req := readRequest(httpreq1pssSelective)
					req.Header.Del("Signature-Input")
					req.Header.Del("Signature")
					prvKey, _ := loadRSAPSSPrivateKey(rsaPSSPrvKey)
					signConfig := NewSignConfig().SignAlg(false).setFakeCreated(1618884473).SetTag("header-example")
					fields := *NewFields().AddHeaders("@authority", "content-digest").AddQueryParam("Pet")
					signer, _ := NewRSAPSSSigner(*prvKey, signConfig, fields)
					sigInput, sig, _ := SignRequest("sig-b22", *signer, req)
					req.Header.Set("Signature-Input", sigInput)
					req.Header.Set("Signature", sig)
					return req
				})(),
			},
			wantKeyID: nil,
			wantAlg:   "",
			wantErr:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDetails, err := RequestDetails(tt.args.signatureName, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("RequestDetails() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !equalStringPtr(gotDetails.KeyID, tt.wantKeyID) {
				t.Errorf("RequestDetails() gotKeyID = %v, want %v", gotDetails.KeyID, tt.wantKeyID)
			}
			if gotDetails.Alg != tt.wantAlg {
				t.Errorf("RequestDetails() gotAlg = %v, want %v", gotDetails.Alg, tt.wantAlg)
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func equalStringPtr(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func TestResponseDetails(t *testing.T) {
	type args struct {
		signatureName string
		res           *http.Response
	}
	tests := []struct {
		name      string
		args      args
		wantKeyID *string
		wantAlg   string
		wantErr   bool
	}{
		{
			name: "happy path",
			args: args{
				signatureName: "sig7",
				res:           readResponse(httpres3),
			},
			wantKeyID: strPtr("my-key"),
			wantAlg:   "",
			wantErr:   false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotDetails, err := ResponseDetails(tt.args.signatureName, tt.args.res)
			if (err != nil) != tt.wantErr {
				t.Errorf("ResponseDetails() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !equalStringPtr(gotDetails.KeyID, tt.wantKeyID) {
				t.Errorf("ResponseDetails() gotKeyID = %v, want %v", gotDetails.KeyID, tt.wantKeyID)
			}
			if gotDetails.Alg != tt.wantAlg {
				t.Errorf("ResponseDetails() gotAlg = %v, want %v", gotDetails.Alg, tt.wantAlg)
			}
		})
	}
}

func TestRequestSignatureNames(t *testing.T) {
	req := readRequest(httpreq8)
	names, err := RequestSignatureNames(req, false)
	assert.NoError(t, err, "failed to fetch signature names")
	assert.ElementsMatch(t, names, []string{"sig3", "sig2", "sig1"}, "did not find all signature names")

	// parseRequest(nil) should return error, not (nil, nil)
	_, err = RequestSignatureNames(nil, false)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nil request")
}

func TestSignResponseNilRequestWhenAssocFieldsRequired(t *testing.T) {
	// Signer has fields from associated request; req=nil should fail with clear error
	priv, pub, err := genP256KeyPair()
	assert.NoError(t, err)
	fields := *NewFields().AddHeaders("@status", "date").
		AddRequestComponent("@authority") // requires associated request
	signer, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key"), fields)
	assert.NoError(t, err)
	res := readResponse(httpres2)
	_, _, err = SignResponse("sig1", *signer, res, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nil request")
	_ = pub

	// Signer without assoc fields; req=nil should succeed
	signerNoAssoc, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key"),
		*NewFields().AddHeaders("@status", "date"))
	assert.NoError(t, err)
	_, _, err = SignResponse("sig1", *signerNoAssoc, res, nil)
	assert.NoError(t, err)
}

func TestResponseSignatureNames(t *testing.T) {
	res := readResponse(httpres8)
	names, err := ResponseSignatureNames(res, false)
	assert.NoError(t, err, "failed to fetch signature names")
	assert.ElementsMatch(t, names, []string{"sig3", "sig2", "sig1"}, "did not find all signature names")
}

func genP256KeyPair() (priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, err error) {
	return genECCKeypair(elliptic.P256())
}

func genP384KeyPair() (priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, err error) {
	return genECCKeypair(elliptic.P384())
}

func genECCKeypair(curve elliptic.Curve) (priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey, err error) {
	priv, err = ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub = priv.Public().(*ecdsa.PublicKey)
	return priv, pub, nil
}

func TestDictionary(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	if err != nil {
		t.Errorf("failed to generate key")
	}
	res := readResponse(httpres2)
	res.Header.Set("X-Dictionary", "a=1, b=2;x=1;y=2, c=(a b c)")
	signer2, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key10"),
		*NewFields().AddHeader("@status").AddDictHeader("x-dictionary", "a"))
	if err != nil {
		t.Errorf("Could not create signer")
	}
	sigInput2, sig2, err := SignResponse("sig2", *signer2, res, nil)
	if err != nil {
		t.Errorf("Could not sign response: %v", err)
	}
	res.Header.Add("Signature-Input", sigInput2)
	res.Header.Add("Signature", sig2)

	// Client verifies response
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key10"),
		*NewFields().AddHeader("@status").AddDictHeader("x-dictionary", "a"))
	if err != nil {
		t.Errorf("Could not create verifier: %v", err)
	}
	err = VerifyResponse("sig2", *verifier2, res, nil)
	if err != nil {
		t.Errorf("Could not verify response: %v", err)
	}
}

// Same as TestDictionary but using Message
func TestMessageDictionary(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	if err != nil {
		t.Errorf("failed to generate key")
	}
	res := readResponse(httpres2)
	res.Header.Set("X-Dictionary", "a=1, b=2;x=1;y=2, c=(a b c)")
	signer2, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key10"),
		*NewFields().AddHeader("@status").AddDictHeader("x-dictionary", "a"))
	if err != nil {
		t.Errorf("Could not create signer")
	}
	sigInput2, sig2, err := SignResponse("sig2", *signer2, res, nil)
	if err != nil {
		t.Errorf("Could not sign response: %v", err)
	}
	res.Header.Add("Signature-Input", sigInput2)
	res.Header.Add("Signature", sig2)

	// Client verifies response
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key10"),
		*NewFields().AddHeader("@status").AddDictHeader("x-dictionary", "a"))
	if err != nil {
		t.Errorf("Could not create verifier: %v", err)
	}
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, nil))
	if err != nil {
		t.Errorf("could not create Message: %s", err)
	}
	_, err = msg.Verify("sig2", *verifier2)
	if err != nil {
		t.Errorf("Could not verify response: %v", err)
	}
}

func TestMultipleSignaturesOld(t *testing.T) {
	priv1, _, err := genP256KeyPair() // no pub, no verify
	if err != nil {
		t.Errorf("Could not create keypair")
	}
	res := readResponse(httpres2)
	signer1, err := NewP256Signer(*priv1, NewSignConfig().SignCreated(false).SetKeyID("key10"), Headers("Content-Type", "Digest"))
	if err != nil {
		t.Errorf("Could not create signer")
	}
	sigInput1, sig1, err := SignResponse("sig2", *signer1, res, nil)
	if err != nil {
		t.Errorf("Could not sign response: %v", err)
	}
	res.Header.Add("Signature-Input", sigInput1)
	res.Header.Add("Signature", sig1)

	priv2, _, err := genP256KeyPair() // no pub, no verify
	if err != nil {
		t.Errorf("Could not create keypair")
	}
	signer2, err := NewP256Signer(*priv2, NewSignConfig().SignCreated(false).SetKeyID("key20"), *NewFields().AddDictHeader("Signature", "sig2"))
	if err != nil {
		t.Errorf("Could not create signer")
	}
	sigInput2, sig2, err := SignResponse("proxy_sig", *signer2, res, nil)
	if err != nil {
		t.Errorf("Proxy could not sign response: %v", err)
	}
	res.Header.Add("Signature-Input", sigInput2)
	res.Header.Add("Signature", sig2)
	wantSigInput := "sig2=(\"content-type\" \"digest\");alg=\"ecdsa-p256-sha256\";keyid=\"key10\",proxy_sig=(\"signature\";key=\"sig2\");alg=\"ecdsa-p256-sha256\";keyid=\"key20\""
	gotSigInput := fold(res.Header.Values("Signature-Input"))
	if gotSigInput != wantSigInput {
		t.Errorf("Signature-Header, want %s, got %s", wantSigInput, gotSigInput)
	}
}

var httpreq9 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: origin.host.internal.example
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 18
Forwarded: for=192.0.2.123
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256", proxy_sig=("signature";key="sig1" "@authority" "forwarded");created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540
Signature: sig1=:hNojB+wWw4A7SYF3qK1S01Y4UP5i2JZFYa2WOlMB4Np5iWmJSO0bDe2hrYRbcIWqVAFjuuCBRsB7lYQJkzbb6g==:, proxy_sig=:YvYVO11F+Q+N4WZNeBdjFKluswwE3vQ4cTXpBwEiMz2hwu0J+wSJLRhHlIZ1N83epfnKDxY9cbNaVlbtr2UOLkw5O5Q5M5yrjx3s1mgDOsV7fuItD6iDyNISCiKRuevl+M+TyYBo10ubG83As5CeeoUdmrtI4G6QX7RqEeX0Xj/CYofHljr/dVzARxskjHEQbTztYVg4WD+LWo1zjx9w5fw26tsOMagfXLpDb4zb4/lgpgyNKoXFwG7c89KId5q+0BC+kryWuA35ZcQGaRPAz/NqzeKq/c7p7b/fmHS71fy1jOaFgWFmD+Z77bJLO8AVKuF0y2fpL3KUYHyITQHOsA==:

{"hello": "world"}

`

// This was superseded once again in draft -17. See TestMultipleSignatures17.
func TestMultipleSignatures(t *testing.T) {
	req := readRequest(httpreq9)
	pubKey1, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "cannot parse ECC public key")
	verifier1, err := NewP256Verifier(*pubKey1, NewVerifyConfig().
		SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), Headers("@method", "@authority", "@path", "content-digest",
		"content-type", "content-length"))
	assert.NoError(t, err, "cannot create verifier1")
	_, err = verifyRequestDebug("sig1", *verifier1, req)
	assert.Error(t, err, "sig1 cannot be verified, because the proxy modified the authority field")

	pubKey2, err := parseRsaPublicKey(rsaPubKey)
	assert.NoError(t, err, "cannot parse RSA public key")
	verifier2, err := NewRSAVerifier(*pubKey2, NewVerifyConfig().
		SetVerifyCreated(false).SetRejectExpired(false).SetKeyID("test-key-rsa"), *NewFields().AddDictHeader("Signature", "sig1").AddHeaders("@authority", "forwarded"))
	assert.NoError(t, err, "cannot create verifier2")
	_, err = verifyRequestDebug("proxy_sig", *verifier2, req)
	assert.NoError(t, err, "proxy signature not verified")
}

// TestSchemeFromRequest verifies that SetSchemeFromRequest correctly overrides @scheme
// when behind a TLS-terminating reverse proxy (req.TLS is nil, X-Forwarded-Proto: https).
func TestSchemeFromRequest(t *testing.T) {
	// Request parsed from raw HTTP has req.TLS == nil; simulate proxy with X-Forwarded-Proto
	req := readRequest(httpreq1)
	req.Header.Set("X-Forwarded-Proto", "https")
	// req.URL may not have Scheme set when parsed from request line; ensure authority matches
	req.URL.Scheme = "" // force use of msg.scheme / schemeOverride

	schemeFromRequest := func(r *http.Request) string {
		return r.Header.Get("X-Forwarded-Proto")
	}

	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	fields := Headers("@method", "@authority", "@scheme", "content-type")
	signConfig := NewSignConfig().SignAlg(false).setFakeCreated(1618884475).SetKeyID("test-shared-secret").SetSchemeFromRequest(schemeFromRequest)
	signer, err := NewHMACSHA256Signer(key, signConfig, fields)
	assert.NoError(t, err)

	sigInput, sig, err := SignRequest("sig1", *signer, req)
	assert.NoError(t, err)
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sig)

	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret").SetSchemeFromRequest(schemeFromRequest), fields)
	assert.NoError(t, err)
	err = VerifyRequest("sig1", *verifier, req)
	assert.NoError(t, err, "verification with SetSchemeFromRequest should succeed")

	// Without SetSchemeFromRequest, req.TLS is nil so scheme would be "http" -> verification fails.
	req2 := readRequest(httpreq1)
	req2.Header.Set("X-Forwarded-Proto", "https")
	req2.URL.Scheme = ""
	req2.Header.Set("Signature-Input", sigInput)
	req2.Header.Set("Signature", sig)
	verifierNoOverride, _ := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-shared-secret"), fields)
	err = VerifyRequest("sig1", *verifierNoOverride, req2)
	assert.Error(t, err, "verification without SetSchemeFromRequest should fail (scheme mismatch)")
}

// TestNonceValidator verifies SetNonceValidator callback for replay prevention.
func TestNonceValidator(t *testing.T) {
	pubKey, err := parseRsaPublicKeyFromPemStr(rsaPSSPubKey)
	assert.NoError(t, err)
	fields := *NewFields()

	t.Run("rejects when validator returns error", func(t *testing.T) {
		req := readRequest(httpreq1pssMinimal) // has nonce "b3k2pp5k7z-50gnwp.yemd"
		verifier, _ := NewRSAPSSVerifier(*pubKey,
			NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss").
				SetNonceValidator(func(nonce string) error { return fmt.Errorf("nonce already seen") }),
			fields)
		err := VerifyRequest("sig-b21", *verifier, req)
		assert.Error(t, err)
	})

	t.Run("accepts when validator returns nil", func(t *testing.T) {
		req := readRequest(httpreq1pssMinimal)
		verifier, _ := NewRSAPSSVerifier(*pubKey,
			NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss").
				SetNonceValidator(func(nonce string) error { return nil }),
			fields)
		err := VerifyRequest("sig-b21", *verifier, req)
		assert.NoError(t, err)
	})

	t.Run("no nonce in signature skips validator", func(t *testing.T) {
		req := readRequest(httpreq1pssSelective) // sig-b22 has no nonce
		validatorCalled := false
		sigB22Fields := *NewFields().AddHeaders("@authority", "content-digest").AddQueryParam("Pet")
		verifier, _ := NewRSAPSSVerifier(*pubKey,
			NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss").
				SetNonceValidator(func(nonce string) error {
					validatorCalled = true
					return fmt.Errorf("should not be called")
				}),
			sigB22Fields)
		err := VerifyRequest("sig-b22", *verifier, req)
		assert.NoError(t, err)
		assert.False(t, validatorCalled, "validator should not be called when signature has no nonce")
	})

	t.Run("invalid signature does not invoke validator", func(t *testing.T) {
		key := bytes.Repeat([]byte("k"), 64)
		var seen []string
		verifier, err := NewHMACSHA256Verifier(key,
			NewVerifyConfig().SetVerifyCreated(false).SetKeyID("k").
				SetNonceValidator(func(n string) error {
					seen = append(seen, n)
					return nil
				}),
			Headers("@method"))
		assert.NoError(t, err)
		req, err := http.NewRequest("GET", "http://example.com/", nil)
		assert.NoError(t, err)
		req.Header.Set("Signature-Input", `sig1=("@method");created=1618884473;nonce="attacker-chosen-nonce-1";keyid="k"`)
		req.Header.Set("Signature", "sig1=:QUFBQQ==:")
		err = VerifyRequest("sig1", *verifier, req)
		assert.Error(t, err)
		assert.Empty(t, seen, "nonce validator must not run for an unverified signature")
	})

	t.Run("nil validator unchanged behavior", func(t *testing.T) {
		req := readRequest(httpreq1pssMinimal)
		verifier, _ := NewRSAPSSVerifier(*pubKey,
			NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-rsa-pss"),
			fields)
		err := VerifyRequest("sig-b21", *verifier, req)
		assert.NoError(t, err)
	})
}

// Same as TestMultipleSignatures but using Message
func TestMessageMultipleSignatures(t *testing.T) {
	msg, err := NewMessage(NewMessageConfig().WithRequest(readRequest(httpreq9)))
	assert.NoError(t, err, "cannot create message")
	pubKey1, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "cannot parse ECC public key")
	verifier1, err := NewP256Verifier(*pubKey1, NewVerifyConfig().
		SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), Headers("@method", "@authority", "@path", "content-digest",
		"content-type", "content-length"))
	assert.NoError(t, err, "cannot create verifier1")
	_, _, err = verifyDebug("sig1", *verifier1, msg)
	assert.Error(t, err, "sig1 cannot be verified, because the proxy modified the authority field")

	pubKey2, err := parseRsaPublicKey(rsaPubKey)
	assert.NoError(t, err, "cannot parse RSA public key")
	verifier2, err := NewRSAVerifier(*pubKey2, NewVerifyConfig().
		SetVerifyCreated(false).SetRejectExpired(false).SetKeyID("test-key-rsa"), *NewFields().AddDictHeader("Signature", "sig1").AddHeaders("@authority", "forwarded"))
	assert.NoError(t, err, "cannot create verifier2")
	_, _, err = verifyDebug("proxy_sig", *verifier2, msg)
	assert.NoError(t, err, "proxy signature not verified")
}

func fold(vs []string) string {
	return strings.Join(vs, ",")
}

var dict1 = `GET /foo?param=value&pet=dog&pet=snake&bar=baz HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Example-Dict:  a=1,    b=2;x=1;y=2,   c=(a   b   c)
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=

`

var dict2 = `GET /foo?param=value&pet=dog&pet=snake&bar=baz HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Example-Dict:  a=1    
Example-Dict:      b=2;x=1;y=2,   c=(a   b   c)
Digest: SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=

`

var httpreq4 = `GET /foo?param=value&pet=dog&pet=snake&bar=baz HTTP/1.1
Host: www.example.com
Date: Tue, 20 Apr 2021 02:07:56 GMT
X-OWS-Header:   Leading and trailing whitespace.
X-Obs-Fold-Header: Obsolete
    line folding.
Empty-Header:
Cache-Control: max-age=60
Cache-Control:    must-revalidate
Example-Dict:  a=1,    b=2;x=1;y=2,   c=(a   b   c)

`

var httpreq5 = `GET /foo HTTP/1.1
Host: www.example.com
Date: Tue, 20 Apr 2021 02:07:56 GMT
Cache-Control: max-age=60
Cache-Control:    must-revalidate

`

func Test_signRequestDebug(t *testing.T) {
	type args struct {
		signatureName string
		signer        Signer
		req           *http.Request
	}
	tests := []struct {
		name               string
		args               args
		wantSignatureInput string
		wantSignature      string
		wantSignatureBase  string
		wantErr            bool
	}{
		{
			name: "normal header, sec. 2.1.1",
			args: args{
				signatureName: "sig1",
				signer:        makeHMACSigner(*NewSignConfig().SignCreated(false), Headers("example-dict")),
				req:           readRequest(dict1),
			},
			wantSignatureInput: "sig1=(\"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:QIpdcJ+ooLtayPLbo/wte3hVTH78oyg6xfKpO1JIXgU=:",
			wantSignatureBase:  "\"example-dict\": a=1,    b=2;x=1;y=2,   c=(a   b   c)\n\"@signature-params\": (\"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "normal header as SFV, sec. 2.1.1",
			args: args{
				signatureName: "sig1",
				signer: (func() Signer {
					s := makeHMACSigner(*NewSignConfig().SignCreated(false), *NewFields().AddStructuredField("example-dict"))
					s.SetStructuredFieldTypes(NewStructuredFieldTypes().AddDictionary("example-dict"))
					return s
				})(),
				req: readRequest(dict1),
			},
			wantSignatureInput: "sig1=(\"example-dict\";sf);alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:rYmKiJM/+dqWmK6NsSOSk5KnZIubvwGPCD8TU0CXVd0=:",
			wantSignatureBase:  "\"example-dict\";sf: a=1, b=2;x=1;y=2, c=(a b c)\n\"@signature-params\": (\"example-dict\";sf);alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "cross-line header, trim",
			args: args{
				signatureName: "sig1",
				signer:        makeHMACSigner(*NewSignConfig().SignCreated(false), Headers("example-dict")),
				req:           readRequest(dict2),
			},
			wantSignatureInput: "sig1=(\"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:xboyl9rhvXv0b7ulp/jt6CrVx8VRhuYixUbk3UmcJ50=:",
			wantSignatureBase:  "\"example-dict\": a=1, b=2;x=1;y=2,   c=(a   b   c)\n\"@signature-params\": (\"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "various headers, Sec. 2.1",
			args: args{
				signatureName: "sig1",
				signer: makeHMACSigner(*NewSignConfig().SignCreated(false),
					Headers("X-OWS-Header", "X-Obs-Fold-Header", "Empty-Header", "Cache-Control", "example-dict")),
				req: readRequest(httpreq4),
			},
			wantSignatureInput: "sig1=(\"x-ows-header\" \"x-obs-fold-header\" \"empty-header\" \"cache-control\" \"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:Xh8fPRbyfFXVnMD44Skm6krxiOIJea6qN22QK88VmjM=:",
			wantSignatureBase:  "\"x-ows-header\": Leading and trailing whitespace.\n\"x-obs-fold-header\": Obsolete line folding.\n\"empty-header\": \n\"cache-control\": max-age=60, must-revalidate\n\"example-dict\": a=1,    b=2;x=1;y=2,   c=(a   b   c)\n\"@signature-params\": (\"x-ows-header\" \"x-obs-fold-header\" \"empty-header\" \"cache-control\" \"example-dict\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "reserialized dictionary headers, Sec. 2.1.2",
			args: args{
				signatureName: "sig1",
				signer: makeHMACSigner(*NewSignConfig().SignCreated(false),
					*NewFields().AddHeaders("Cache-Control").AddDictHeader("example-dict", "a").AddDictHeader("example-dict", "b").AddDictHeader("example-dict", "c")),
				req: readRequest(httpreq4),
			},
			wantSignatureInput: "sig1=(\"cache-control\" \"example-dict\";key=\"a\" \"example-dict\";key=\"b\" \"example-dict\";key=\"c\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:ZgRaU7rBGNrMr2aEpKjXYU6sReB0V+Uks2jpm30jh24=:",
			wantSignatureBase:  "\"cache-control\": max-age=60, must-revalidate\n\"example-dict\";key=\"a\": 1\n\"example-dict\";key=\"b\": 2;x=1;y=2\n\"example-dict\";key=\"c\": (a b c)\n\"@signature-params\": (\"cache-control\" \"example-dict\";key=\"a\" \"example-dict\";key=\"b\" \"example-dict\";key=\"c\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "URL encoding, Sec. 2.2.7",
			args: args{
				signatureName: "sig1",
				signer: makeHMACSigner(*NewSignConfig().SignCreated(false),
					*NewFields().AddHeaders("@method", "@query")),
				req: readRequest(httpreq7),
			},
			wantSignatureInput: "sig1=(\"@method\" \"@query\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:uRzbky9o4AYp/yKqqPLHjOJ0SHYFRWRmczj9cb6tMTo=:",
			wantSignatureBase:  "\"@method\": POST\n\"@query\": ?param=value&foo=bar&baz=bat%2Dman\n\"@signature-params\": (\"@method\" \"@query\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "issue #1, @request-target",
			args: args{
				signatureName: "sig1",
				signer:        makeHMACSigner(*NewSignConfig().SignCreated(false), Headers("@request-target")),
				req:           readRequest(httpreq2),
			},
			wantSignatureInput: "sig1=(\"@request-target\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:z8fRhDS1tbmNinLWIUKLGgUT7e/Kk4lda3zwGVxJJGA=:",
			wantSignatureBase:  "\"@request-target\": /foo?param=value&pet=dog&pet=snake&bar=baz\n\"@signature-params\": (\"@request-target\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
		{
			name: "issue #1, @request-target, no path params",
			args: args{
				signatureName: "sig1",
				signer:        makeHMACSigner(*NewSignConfig().SignCreated(false), Headers("@request-target")),
				req:           readRequest(httpreq5),
			},
			wantSignatureInput: "sig1=(\"@request-target\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantSignature:      "sig1=:QH4dlxNv1P4mbPlWE3PwOc3sp1oeC2rE/OESjve4JJQ=:",
			wantSignatureBase:  "\"@request-target\": /foo\n\"@signature-params\": (\"@request-target\");alg=\"hmac-sha256\";keyid=\"test-key-hmac\"",
			wantErr:            false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotSignatureInput, gotSignature, gotSignatureBase, err := signRequestDebug(tt.args.signatureName, tt.args.signer, tt.args.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("signRequestDebug() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if gotSignatureInput != tt.wantSignatureInput {
				t.Errorf("signRequestDebug() gotSignatureInput = %v, want %v", gotSignatureInput, tt.wantSignatureInput)
			}
			if gotSignature != tt.wantSignature {
				t.Errorf("signRequestDebug() gotSignature = %v, want %v", gotSignature, tt.wantSignature)
			}
			if gotSignatureBase != tt.wantSignatureBase {
				t.Errorf("signRequestDebug() gotSignatureBase = %v, want %v", gotSignatureBase, tt.wantSignatureBase)
			}
		})
	}
}

func TestVerifyResponse(t *testing.T) {
	type args struct {
		signatureName string
		verifier      Verifier
		res           *http.Response
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "test case B.2.4",
			args: args{
				signatureName: "sig-b24",
				verifier: (func() Verifier {
					pubKey, err := parseECPublicKeyFromPemStr(p256PubKey2)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), *NewFields())
					return *verifier
				})(),
				res: readResponse(httpres4),
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := VerifyResponse(tt.args.signatureName, tt.args.verifier, tt.args.res, nil); (err != nil) != tt.wantErr {
				t.Errorf("VerifyResponse() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// Same as TestVerifyResponse but using Message
func TestMessageVerifyResponse(t *testing.T) {
	type args struct {
		signatureName string
		verifier      Verifier
		res           *http.Response
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "test case B.2.4",
			args: args{
				signatureName: "sig-b24",
				verifier: (func() Verifier {
					pubKey, err := parseECPublicKeyFromPemStr(p256PubKey2)
					if err != nil {
						t.Errorf("cannot parse public key: %v", err)
					}
					verifier, _ := NewP256Verifier(*pubKey, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), *NewFields())
					return *verifier
				})(),
				res: readResponse(httpres4),
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := NewMessage(NewMessageConfig().WithResponse(tt.args.res, nil))
			if err != nil {
				t.Errorf("could not create Message: %s", err)
			}
			if _, err = msg.Verify(tt.args.signatureName, tt.args.verifier); (err != nil) != tt.wantErr {
				t.Errorf("VerifyResponse() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestOptionalSign(t *testing.T) {
	req := readRequest(httpreq2)
	f1 := NewFields().AddHeader("date").AddHeaderOptional("x-optional")
	key1 := bytes.Repeat([]byte{0x55}, 64)
	signer1, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create signer")
	signatureInput, _, signatureBase, err := signRequestDebug("sig1", *signer1, req)
	assert.NoError(t, err, "Should not fail with optional header absent")
	assert.Equal(t, "sig1=(\"date\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@signature-params\": (\"date\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)

	req.Header.Add("X-Optional", "value")
	signatureInput, _, signatureBase, err = signRequestDebug("sig1", *signer1, req)
	assert.NoError(t, err, "Should not fail with optional header present")
	assert.Equal(t, "sig1=(\"date\" \"x-optional\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"x-optional\": value\n\"@signature-params\": (\"date\" \"x-optional\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)

	f2 := f1.AddQueryParamExt("bla", true, false, false).AddQueryParamExt("bar", true, false, false)
	signer2, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f2)
	assert.NoError(t, err, "Could not create signer")
	signatureInput, _, signatureBase, err = signRequestDebug("sig1", *signer2, req)
	assert.NoError(t, err, "Should not fail with query params")
	assert.Equal(t, "sig1=(\"date\" \"x-optional\" \"@query-param\";name=\"bar\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"x-optional\": value\n\"@query-param\";name=\"bar\": baz\n\"@signature-params\": (\"date\" \"x-optional\" \"@query-param\";name=\"bar\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)

	res1 := readResponse(httpres2)
	res1.Header.Set("X-Dictionary", "a=1,    b=2;x=1;y=2,    c=(a b c)")
	f3 := NewFields().AddDictHeaderExt("x-dictionary", "a", true, false, false).AddDictHeaderExt("x-dictionary", "zz", true, false, false)
	signer3, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f3)
	assert.NoError(t, err, "Could not create signer")
	signatureInput, _, signatureBase, err = signResponseDebug("sig1", *signer3, res1, nil)
	assert.NoError(t, err, "Should not fail with dict headers")
	assert.Equal(t, "sig1=(\"x-dictionary\";key=\"a\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"x-dictionary\";key=\"a\": 1\n\"@signature-params\": (\"x-dictionary\";key=\"a\");created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)

	res2 := readResponse(httpres2)
	res2.Header.Set("X-Dictionary", "a=1,    b=2;x=1;y=2,    c=(a  b  c)")
	f4 := NewFields().AddStructuredFieldExt("x-dictionary", true, false, false).AddStructuredFieldExt("x-not-a-dictionary", true, false, false)
	signer4, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f4)
	assert.NoError(t, err, "Could not create signer")
	signer4.SetStructuredFieldTypes(NewStructuredFieldTypes().AddDictionary("x-dictionary").AddDictionary("x-not-a-dictionary"))
	signatureInput, _, signatureBase, err = signResponseDebug("sig1", *signer4, res2, nil)
	assert.NoError(t, err, "Should not fail with structured fields")
	assert.Equal(t, "sig1=(\"x-dictionary\";sf);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"x-dictionary\";sf: a=1, b=2;x=1;y=2, c=(a b c)\n\"@signature-params\": (\"x-dictionary\";sf);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)
}

func TestAssocMessage(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x66}, 64)
	assocReq := readRequest(httpreq2)
	res1 := readResponse(httpres2)
	res1.Header.Set("X-Dictionary", "a=1,    b=2;x=1;y=2,    c=(a b c)")
	f3 := NewFields().AddDictHeaderExt("x-dictionary", "a", true, false, false).AddDictHeaderExt("x-dictionary", "zz", true, false, false).
		AddQueryParamExt("bar", false, true, false)
	signer3, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f3)
	assert.NoError(t, err, "Could not create signer")
	signatureInput, signature, signatureBase, err := signResponseDebug("sig1", *signer3, res1, assocReq)
	assert.NoError(t, err, "Should not fail with dict headers")
	assert.Equal(t, "sig1=(\"x-dictionary\";key=\"a\" \"@query-param\";name=\"bar\";req);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"x-dictionary\";key=\"a\": 1\n\"@query-param\";name=\"bar\";req: baz\n\"@signature-params\": (\"x-dictionary\";key=\"a\" \"@query-param\";name=\"bar\";req);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)
	res1.Header.Add("Signature-Input", signatureInput)
	res1.Header.Add("Signature", signature)

	verifier, err := NewHMACSHA256Verifier(key1, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key1"), *f3)
	assert.NoError(t, err, "Should create verifier")
	err = VerifyResponse("sig1", *verifier, res1, assocReq)
	assert.NoError(t, err, "Verification should succeed")
}

// Same as TestAssocMessage but using Message
func TestMessageAssocRequest(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x66}, 64)
	assocReq := readRequest(httpreq2)
	res1 := readResponse(httpres2)
	res1.Header.Set("X-Dictionary", "a=1,    b=2;x=1;y=2,    c=(a b c)")
	f3 := NewFields().AddDictHeaderExt("x-dictionary", "a", true, false, false).AddDictHeaderExt("x-dictionary", "zz", true, false, false).
		AddQueryParamExt("bar", false, true, false)
	signer3, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(9999).SetKeyID("key1"), *f3)
	assert.NoError(t, err, "Could not create signer")
	signatureInput, signature, signatureBase, err := signResponseDebug("sig1", *signer3, res1, assocReq)
	assert.NoError(t, err, "Should not fail with dict headers")
	assert.Equal(t, "sig1=(\"x-dictionary\";key=\"a\" \"@query-param\";name=\"bar\";req);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureInput)
	assert.Equal(t, "\"x-dictionary\";key=\"a\": 1\n\"@query-param\";name=\"bar\";req: baz\n\"@signature-params\": (\"x-dictionary\";key=\"a\" \"@query-param\";name=\"bar\";req);created=9999;alg=\"hmac-sha256\";keyid=\"key1\"", signatureBase)
	res1.Header.Add("Signature-Input", signatureInput)
	res1.Header.Add("Signature", signature)

	verifier, err := NewHMACSHA256Verifier(key1, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key1"), *f3)
	assert.NoError(t, err, "Should create verifier")
	msg, err := NewMessage(NewMessageConfig().WithResponse(res1, assocReq))
	assert.NoError(t, err, "Should create message")
	_, err = msg.Verify("sig1", *verifier)
	assert.NoError(t, err, "Verification should succeed")
}

var httpreq6 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"
Signature:  sig1=:LAH8BjcfcOcLojiuOBFWn0P5keD3xAOuJRGziCLuD8r5MW9S0RoXXLzLSRfGY/3SF8kVIkHjE13SEFdTo4Af/fJ/Pu9wheqoLVdwXyY/UkBIS1M8Brc8IODsn5DFIrG0IrburbLi0uCc+E2ZIIb6HbUJ+o+jP58JelMTe0QE3IpWINTEzpxjqDf5/Df+InHCAkQCTuKsamjWXUpyOT1Wkxi7YPVNOjW4MfNuTZ9HdbD2Tr65+BXeTG9ZS/9SWuXAc+BZ8WyPz0QRz//ec3uWXd7bYYODSjRAxHqX+S1ag3LZElYyUKaAIjZ8MGOt4gXEwCSLDv/zqxZeWLj/PDkn6w==:

{"hello": "world"}
`

var httpres6 = `HTTP/1.1 503 Service Unavailable
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 62
Signature-Input: reqres=("@status" "content-length" "content-type" "signature";req;key="sig1");created=1618884479;keyid="test-key-ecc-p256"
Signature: reqres=:vR1E+sDgh0J3dZyVdPc7mK0ZbEMW3N47eDpFjXLE9g95Gx1KQLpdOmDQfedgdLzaFCqfD0WPn9e9/jubyUuZRw==:

{"busy": true, "message": "Your call is very important to us"}
`

var httpreq7 = `POST /path?param=value&foo=bar&baz=bat%2Dman HTTP/1.1
Host: www.example.com

`

var httpreq8 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Type: application/json
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Length: 18
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"
Signature:  sig1=:LAH8BjcfcOcLojiuOBFWn0P5keD3xAOuJRGziCLuD8r5MW9S0RoXXLzLSRfGY/3SF8kVIkHjE13SEFdTo4Af/fJ/Pu9wheqoLVdwXyY/UkBIS1M8Brc8IODsn5DFIrG0IrburbLi0uCc+E2ZIIb6HbUJ+o+jP58JelMTe0QE3IpWINTEzpxjqDf5/Df+InHCAkQCTuKsamjWXUpyOT1Wkxi7YPVNOjW4MfNuTZ9HdbD2Tr65+BXeTG9ZS/9SWuXAc+BZ8WyPz0QRz//ec3uWXd7bYYODSjRAxHqX+S1ag3LZElYyUKaAIjZ8MGOt4gXEwCSLDv/zqxZeWLj/PDkn6w==:
Signature:  sig2=:LAH8BjcfcOcLojiuOBFWn0P5keD3xAOuJRGziCLuD8r5MW9S0RoXXLzLSRfGY/3SF8kVIkHjE13SEFdTo4Af/fJ/Pu9wheqoLVdwXyY/UkBIS1M8Brc8IODsn5DFIrG0IrburbLi0uCc+E2ZIIb6HbUJ+o+jP58JelMTe0QE3IpWINTEzpxjqDf5/Df+InHCAkQCTuKsamjWXUpyOT1Wkxi7YPVNOjW4MfNuTZ9HdbD2Tr65+BXeTG9ZS/9SWuXAc+BZ8WyPz0QRz//ec3uWXd7bYYODSjRAxHqX+S1ag3LZElYyUKaAIjZ8MGOt4gXEwCSLDv/zqxZeWLj/PDkn6w==:
Signature-Input: sig3=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"
Signature-Input: sig2=("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884475;keyid="test-key-rsa-pss"
Signature:  sig3=:LAH8BjcfcOcLojiuOBFWn0P5keD3xAOuJRGziCLuD8r5MW9S0RoXXLzLSRfGY/3SF8kVIkHjE13SEFdTo4Af/fJ/Pu9wheqoLVdwXyY/UkBIS1M8Brc8IODsn5DFIrG0IrburbLi0uCc+E2ZIIb6HbUJ+o+jP58JelMTe0QE3IpWINTEzpxjqDf5/Df+InHCAkQCTuKsamjWXUpyOT1Wkxi7YPVNOjW4MfNuTZ9HdbD2Tr65+BXeTG9ZS/9SWuXAc+BZ8WyPz0QRz//ec3uWXd7bYYODSjRAxHqX+S1ag3LZElYyUKaAIjZ8MGOt4gXEwCSLDv/zqxZeWLj/PDkn6w==:

{"hello": "world"}
`

var httpres8 = `HTTP/1.1 503 Service Unavailable
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 62
Signature-Input: sig2=("@status" "content-length" "content-type" "signature";req;key="sig1");created=1618884479;keyid="test-key-ecc-p256"
Signature: sig2=:vR1E+sDgh0J3dZyVdPc7mK0ZbEMW3N47eDpFjXLE9g95Gx1KQLpdOmDQfedgdLzaFCqfD0WPn9e9/jubyUuZRw==:
Signature-Input: sig1=("@status" "content-length" "content-type" "signature";req;key="sig1");created=1618884479;keyid="test-key-ecc-p256"
Signature-Input: sig3=("@status" "content-length" "content-type" "signature";req;key="sig1");created=1618884479;keyid="test-key-ecc-p256"
Signature: sig3=:vR1E+sDgh0J3dZyVdPc7mK0ZbEMW3N47eDpFjXLE9g95Gx1KQLpdOmDQfedgdLzaFCqfD0WPn9e9/jubyUuZRw==:
Signature: sig1=:vR1E+sDgh0J3dZyVdPc7mK0ZbEMW3N47eDpFjXLE9g95Gx1KQLpdOmDQfedgdLzaFCqfD0WPn9e9/jubyUuZRw==:

{"busy": true, "message": "Your call is very important to us"}
`

// ";req" use case from draft, Sec. 2.3 of draft -10
// Note this has been changed with draft -17, see TestRequestBinding17
func TestRequestBinding(t *testing.T) {
	req := readRequest(httpreq6)
	contentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(contentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate digest")

	res := readResponse(httpres6)
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields()
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	err = VerifyResponse("reqres", *verifier2, res, req)
	assert.NoError(t, err, "verify response")
}

// Same as TestRequestBinding but using Message
func TestMessageRequestBinding(t *testing.T) {
	req := readRequest(httpreq6)
	contentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(contentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate digest")

	res := readResponse(httpres6)
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields()
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, req))
	if err != nil {
		t.Errorf("could not create Message: %s", err)
	}
	_, err = msg.Verify("reqres", *verifier2)
	assert.NoError(t, err, "verify response")
}

func TestOptionalVerify(t *testing.T) {
	req := readRequest(httpreq2)
	req.Header.Add("X-Opt1", "val1")
	f1 := NewFields().AddHeader("date").AddHeaderOptional("x-opt1")
	key1 := bytes.Repeat([]byte{0x66}, 64)
	signer, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(8888).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create signer")
	sigInput, signature, err := SignRequest("sig1", *signer, req)
	assert.NoError(t, err, "Should not fail with optional header present")
	req.Header.Add("Signature-Input", sigInput)
	req.Header.Add("Signature", signature)

	verifier, err := NewHMACSHA256Verifier(key1, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create verifier")
	err = VerifyRequest("sig1", *verifier, req)
	assert.NoError(t, err, "Should not fail: present and signed")

	req.Header.Del("X-Opt1") // header absent but included in covered components
	err = VerifyRequest("sig1", *verifier, req)
	assert.Error(t, err, "Should fail: absent and signed")

	req = readRequest(httpreq2) // header present but not signed
	req.Header.Add("X-Opt1", "val1")
	f2 := NewFields().AddHeader("date") // without the optional header
	signer, err = NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(2222).SetKeyID("key1"), *f2)
	assert.NoError(t, err, "Should not fail to create Signer")
	sigInput, signature, err = SignRequest("sig1", *signer, req)
	assert.NoError(t, err, "Should not fail with redundant header present")
	req.Header.Add("Signature-Input", sigInput)
	req.Header.Add("Signature", signature)

	err = VerifyRequest("sig1", *verifier, req)
	assert.Error(t, err, "Should fail: present and not signed")

	req.Header.Del("X-Opt1")
	err = VerifyRequest("sig1", *verifier, req)
	assert.NoError(t, err, "Should not fail: absent and not signed")
}

// Same as TestOptionalVerify but using Message
func TestMessageOptionalVerify(t *testing.T) {
	req := readRequest(httpreq2)
	req.Header.Add("X-Opt1", "val1")
	f1 := NewFields().AddHeader("date").AddHeaderOptional("x-opt1")
	key1 := bytes.Repeat([]byte{0x66}, 64)
	signer, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(8888).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create signer")
	sigInput, signature, err := SignRequest("sig1", *signer, req)
	assert.NoError(t, err, "Should not fail with optional header present")
	req.Header.Add("Signature-Input", sigInput)
	req.Header.Add("Signature", signature)

	verifier, err := NewHMACSHA256Verifier(key1, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create verifier")
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify("sig1", *verifier)
	assert.NoError(t, err, "Should not fail: present and signed")

	req.Header.Del("X-Opt1") // header absent but included in covered components
	msg, err = NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify("sig1", *verifier)
	assert.Error(t, err, "Should fail: absent and signed")

	req = readRequest(httpreq2) // header present but not signed
	req.Header.Add("X-Opt1", "val1")
	f2 := NewFields().AddHeader("date") // without the optional header
	signer, err = NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(2222).SetKeyID("key1"), *f2)
	assert.NoError(t, err, "Should not fail to create Signer")
	sigInput, signature, err = SignRequest("sig1", *signer, req)
	assert.NoError(t, err, "Should not fail with redundant header present")
	req.Header.Add("Signature-Input", sigInput)
	req.Header.Add("Signature", signature)

	msg, err = NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify("sig1", *verifier)
	assert.Error(t, err, "Should fail: present and not signed")

	req.Header.Del("X-Opt1")
	msg, err = NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify("sig1", *verifier)
	assert.NoError(t, err, "Should not fail: absent and not signed")
}

func TestBinarySequence(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	assert.NoError(t, err, "failed to generate key")
	res := readResponse(httpres2)
	res.Header.Add("Set-Cookie", "a=1, b=2;x=1;y=2, c=(a b c)")
	res.Header.Add("Set-Cookie", "d=5, eee")

	// First signature try fails
	signer1, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, false, false, false))
	assert.NoError(t, err, "could not create signer")
	_, _, err = SignResponse("sig2", *signer1, res, nil)
	assert.Error(t, err, "signature should have failed")

	signer2, err := NewP256Signer(*priv, NewSignConfig().setFakeCreated(1659563420).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, true, false, false))
	assert.NoError(t, err, "could not create signer")
	sigInput, sig, sigBase, err := signResponseDebug("sig2", *signer2, res, nil)
	assert.NoError(t, err, "could not sign response")
	assert.Equal(t, "\"@status\": 200\n\"set-cookie\";bs: :YT0xLCBiPTI7eD0xO3k9MiwgYz0oYSBiIGMp:, :ZD01LCBlZWU=:\n\"@signature-params\": (\"@status\" \"set-cookie\";bs);created=1659563420;alg=\"ecdsa-p256-sha256\";keyid=\"key20\"", sigBase, "unexpected signature base")
	res.Header.Add("Signature-Input", sigInput)
	res.Header.Add("Signature", sig)

	// Client verifies response - should fail
	verifier1, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, false, false, false))
	assert.NoError(t, err, "could not create verifier")
	err = VerifyResponse("sig2", *verifier1, res, nil)
	assert.Error(t, err, "binary sequence verified as non-bs")

	// Client verifies response - should succeed
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, true, false, false))
	assert.NoError(t, err, "could not create verifier")
	err = VerifyResponse("sig2", *verifier2, res, nil)
	assert.NoError(t, err, "could not verify response")
}

// Same as TestBinarySequence but using Message
func TestMessageBinarySequence(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	assert.NoError(t, err, "failed to generate key")
	res := readResponse(httpres2)
	res.Header.Add("Set-Cookie", "a=1, b=2;x=1;y=2, c=(a b c)")
	res.Header.Add("Set-Cookie", "d=5, eee")

	// First signature try fails
	signer1, err := NewP256Signer(*priv, NewSignConfig().SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, false, false, false))
	assert.NoError(t, err, "could not create signer")
	_, _, err = SignResponse("sig2", *signer1, res, nil)
	assert.Error(t, err, "signature should have failed")

	signer2, err := NewP256Signer(*priv, NewSignConfig().setFakeCreated(1659563420).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, true, false, false))
	assert.NoError(t, err, "could not create signer")
	sigInput, sig, sigBase, err := signResponseDebug("sig2", *signer2, res, nil)
	assert.NoError(t, err, "could not sign response")
	assert.Equal(t, "\"@status\": 200\n\"set-cookie\";bs: :YT0xLCBiPTI7eD0xO3k9MiwgYz0oYSBiIGMp:, :ZD01LCBlZWU=:\n\"@signature-params\": (\"@status\" \"set-cookie\";bs);created=1659563420;alg=\"ecdsa-p256-sha256\";keyid=\"key20\"", sigBase, "unexpected signature base")
	res.Header.Add("Signature-Input", sigInput)
	res.Header.Add("Signature", sig)

	// Client verifies response - should fail
	verifier1, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, false, false, false))
	assert.NoError(t, err, "could not create verifier")
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, nil))
	assert.NoError(t, err, "could not create message")
	_, err = msg.Verify("sig2", *verifier1)
	assert.Error(t, err, "binary sequence verified as non-bs")

	// Client verifies response - should succeed
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key20"),
		*NewFields().AddHeader("@status").AddHeaderExt("set-cookie", false, true, false, false))
	assert.NoError(t, err, "could not create verifier")
	msg, err = NewMessage(NewMessageConfig().WithResponse(res, nil))
	assert.NoError(t, err, "could not create message")
	_, err = msg.Verify("sig2", *verifier2)
	assert.NoError(t, err, "could not verify response")
}

func TestSignatureTag(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	assert.NoError(t, err, "failed to generate key")
	res := readResponse(httpres2)

	signer1, err := NewP256Signer(*priv, NewSignConfig().SetTag("ctx1").setFakeCreated(1660755826).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	sigInput, sig, sigBase, err := signResponseDebug("sig2", *signer1, res, nil)
	assert.NoError(t, err, "signature failed")
	assert.Equal(t, "\"@status\": 200\n\"@signature-params\": (\"@status\");created=1660755826;alg=\"ecdsa-p256-sha256\";tag=\"ctx1\";keyid=\"key21\"", sigBase, "unexpected signature base")
	res.Header.Add("Signature-Input", sigInput)
	res.Header.Add("Signature", sig)

	// Signature should fail with malformed tag
	signer2, err := NewP256Signer(*priv, NewSignConfig().SetTag("ctx1\x00").SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	_, _, _, err = signResponseDebug("sig2", *signer2, res, nil)
	assert.Error(t, err, "signature should fail")

	// Signature should fail when the key ID is an empty string
	signer3, err := NewP256Signer(*priv, NewSignConfig().SetKeyID(""),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	_, _, _, err = signResponseDebug("sig2", *signer3, res, nil)
	assert.Error(t, err, "signature should fail")

	// Client verifies response - should succeed, no tag constraint
	verifier1, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	err = VerifyResponse("sig2", *verifier1, res, nil)
	assert.NoError(t, err, "failed to verify response")

	// Client verifies response - should succeed, correct tag
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetAllowedTags([]string{"ctx3", "ctx2", "ctx1"}).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	err = VerifyResponse("sig2", *verifier2, res, nil)
	assert.NoError(t, err, "failed to verify response")

	// Client verifies response - should fail, incorrect tags
	verifier3, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetAllowedTags([]string{"ctx5", "ctx6", "ctx7"}).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	err = VerifyResponse("sig2", *verifier3, res, nil)
	assert.Error(t, err, "should have failed to verify response")
}

// Same as TestSignatureTag but using Message
func TestMessageSignatureTag(t *testing.T) {
	priv, pub, err := genP256KeyPair()
	assert.NoError(t, err, "failed to generate key")
	res := readResponse(httpres2)

	signer1, err := NewP256Signer(*priv, NewSignConfig().SetTag("ctx1").setFakeCreated(1660755826).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	sigInput, sig, sigBase, err := signResponseDebug("sig2", *signer1, res, nil)
	assert.NoError(t, err, "signature failed")
	assert.Equal(t, "\"@status\": 200\n\"@signature-params\": (\"@status\");created=1660755826;alg=\"ecdsa-p256-sha256\";tag=\"ctx1\";keyid=\"key21\"", sigBase, "unexpected signature base")
	res.Header.Add("Signature-Input", sigInput)
	res.Header.Add("Signature", sig)

	// Signature should fail with malformed tag
	signer2, err := NewP256Signer(*priv, NewSignConfig().SetTag("ctx1\x00").SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	_, _, _, err = signResponseDebug("sig2", *signer2, res, nil)
	assert.Error(t, err, "signature should fail")

	// Signature should fail when the key ID is an empty string
	signer3, err := NewP256Signer(*priv, NewSignConfig().SetKeyID(""),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create signer")
	_, _, _, err = signResponseDebug("sig2", *signer3, res, nil)
	assert.Error(t, err, "signature should fail")

	// Client verifies response - should succeed, no tag constraint
	verifier1, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, nil))
	assert.NoError(t, err, "could not create message")
	_, err = msg.Verify("sig2", *verifier1)
	assert.NoError(t, err, "failed to verify response")

	// Client verifies response - should succeed, correct tag
	verifier2, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetAllowedTags([]string{"ctx3", "ctx2", "ctx1"}).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	msg, err = NewMessage(NewMessageConfig().WithResponse(res, nil))
	assert.NoError(t, err, "could not create message")
	_, err = msg.Verify("sig2", *verifier2)
	assert.NoError(t, err, "failed to verify response")

	// Client verifies response - should fail, incorrect tags
	verifier3, err := NewP256Verifier(*pub, NewVerifyConfig().SetVerifyCreated(false).SetAllowedTags([]string{"ctx5", "ctx6", "ctx7"}).SetKeyID("key21"),
		*NewFields().AddHeader("@status"))
	assert.NoError(t, err, "could not create verifier")
	msg, err = NewMessage(NewMessageConfig().WithResponse(res, nil))
	assert.NoError(t, err, "could not create message")
	_, err = msg.Verify("sig2", *verifier3)
	assert.Error(t, err, "should have failed to verify response")
}

var httpTransform1 = `GET /demo?name1=Value1&Name2=value2 HTTP/1.1
Host: example.org
Date: Fri, 15 Jul 2022 14:24:55 GMT
Accept: application/json
Accept: */*
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

var httpTransform2 = `GET /demo?name1=Value1&Name2=value2&param=added HTTP/1.1
Host: example.org
Date: Fri, 15 Jul 2022 14:24:55 GMT
Accept: application/json
Accept: */*
Accept-Language: en-US,en;q=0.5
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

var httpTransform3 = `GET /demo?name1=Value1&Name2=value2 HTTP/1.1
Host: example.org
Referer: https://developer.example.org/demo
Accept: application/json, */*
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

var httpTransform4 = `GET /demo?name1=Value1&Name2=value2 HTTP/1.1
Accept: application/json
Accept: */*
Date: Fri, 15 Jul 2022 14:24:55 GMT
Host: example.org
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

var httpTransform5 = `POST /demo?name1=Value1&Name2=value2 HTTP/1.1
Host: example.com
Date: Fri, 15 Jul 2022 14:24:55 GMT
Accept: application/json
Accept: */*
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

var httpTransform6 = `GET /demo?name1=Value1&Name2=value2 HTTP/1.1
Host: example.org
Date: Fri, 15 Jul 2022 14:24:55 GMT
Accept: */*
Accept: application/json
Signature-Input: transform=("@method" "@path" "@authority" "accept");created=1618884473;keyid="test-key-ed25519"
Signature: transform=:ZT1kooQsEHpZ0I1IjCqtQppOmIqlJPeo7DHR3SoMn0s5JZ1eRGS0A+vyYP9t/LXlh5QMFFQ6cpLt2m0pmj3NDA==:

`

func testOneTransformation(t *testing.T, msg string, verifies bool) {
	// Initial verification successful
	prvKey, err := parseEdDSAPrivateKeyFromPemStr(ed25519PrvKey)
	if err != nil {
		t.Errorf("cannot parse public key: %v", err)
	}
	pubKey := prvKey.Public().(ed25519.PublicKey)
	verifier, err := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false), *NewFields())
	assert.NoError(t, err, "could not create verifier")
	req := readRequest(msg)
	err = VerifyRequest("transform", *verifier, req)
	if verifies {
		assert.NoError(t, err, "failed to verify request")
	} else {
		assert.Error(t, err, "should fail to verify request")
	}
}

func TestTransformations(t *testing.T) {
	testOneTransformation(t, httpTransform1, true)
	testOneTransformation(t, httpTransform2, true)
	testOneTransformation(t, httpTransform3, true)
	testOneTransformation(t, httpTransform4, true)
	testOneTransformation(t, httpTransform5, false)
	testOneTransformation(t, httpTransform6, false)
}

func testMessageOneTransformation(t *testing.T, reqStr string, verifies bool) {
	// Initial verification successful
	prvKey, err := parseEdDSAPrivateKeyFromPemStr(ed25519PrvKey)
	if err != nil {
		t.Errorf("cannot parse public key: %v", err)
	}
	pubKey := prvKey.Public().(ed25519.PublicKey)
	verifier, err := NewEd25519Verifier(pubKey, NewVerifyConfig().SetVerifyCreated(false), *NewFields())
	assert.NoError(t, err, "could not create verifier")
	req := readRequest(reqStr)
	msg, err := NewMessage(NewMessageConfig().WithRequest(req))
	assert.NoError(t, err, "could not create Message")
	_, err = msg.Verify("transform", *verifier)
	if verifies {
		assert.NoError(t, err, "failed to verify request")
	} else {
		assert.Error(t, err, "should fail to verify request")
	}
}

// Same as TestTransformations but using Message
func TestMessageTransformations(t *testing.T) {
	testMessageOneTransformation(t, httpTransform1, true)
	testMessageOneTransformation(t, httpTransform2, true)
	testMessageOneTransformation(t, httpTransform3, true)
	testMessageOneTransformation(t, httpTransform4, true)
	testMessageOneTransformation(t, httpTransform5, false)
	testMessageOneTransformation(t, httpTransform6, false)
}

var httpreq10 = `GET /parameters?var=this%20is%20a%20big%0Amultiline%20value&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something HTTP/1.1
Host: www.example.com	
Date: Tue, 20 Apr 2021 02:07:56 GMT	

`

func TestQPEncoding(t *testing.T) {
	req := readRequest(httpreq10)
	f1 := NewFields().AddQueryParam("var").AddQueryParam("bar").AddQueryParam("façade\": ")
	key1 := bytes.Repeat([]byte{0x67}, 64)
	signer, err := NewHMACSHA256Signer(key1, NewSignConfig().setFakeCreated(8888).SetKeyID("key1"), *f1)
	assert.NoError(t, err, "Could not create signer")
	_, _, sigBase, err := signRequestDebug("sig1", *signer, req)
	assert.NoError(t, err, "Should not fail while signing weird QPs")
	expected := `"@query-param";name="var": this%20is%20a%20big%0Amultiline%20value
"@query-param";name="bar": with%20plus%20whitespace
"@query-param";name="fa%C3%A7ade%22%3A%20": something
"@signature-params": ("@query-param";name="var" "@query-param";name="bar" "@query-param";name="fa%C3%A7ade%22%3A%20");created=8888;alg="hmac-sha256";keyid="key1"`
	assert.Equal(t, expected, sigBase)
}

var httpreq11 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Type: application/json
Content-Length: 18

{"hello": "world"}
`

var httpres9 = `HTTP/1.1 503 Service Unavailable
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 62
Content-Digest: sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
Signature-Input: reqres=("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req);created=1618884479;keyid="test-key-ecc-p256"
Signature: reqres=:dMT/A/76ehrdBTD/2Xx8QuKV6FoyzEP/I9hdzKN8LQJLNgzU4W767HK05rx1i8meNQQgQPgQp8wq2ive3tV5Ag==:

{"busy": true, "message": "Your call is very important to us"}
`

// ";req" use case from draft, with the latest draft -17 corrections (Sec. 2.4), and fixed with PR #2591
func TestRequestBinding17(t *testing.T) {
	req := readRequest(httpreq11)
	reqContentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(reqContentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate request digest")

	res := readResponse(httpres9)
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields().AddHeaders("@status", "content-digest", "content-type").
		AddRequestComponent("@authority").
		AddRequestComponent("@method").
		AddRequestComponent("@path").
		AddRequestComponent("content-digest")
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	sigBase, err := verifyResponseDebug("reqres", *verifier2, res, req)
	expected := `"@status": 503
"content-digest": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
"content-type": application/json
"@authority";req: example.com
"@method";req: POST
"@path";req: /foo
"content-digest";req: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
"@signature-params": ("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req);created=1618884479;keyid="test-key-ecc-p256"`
	assert.NoError(t, err, "verify response")
	assert.Equal(t, expected, sigBase, "Incorrect signature base for response")

	responseContentDigest := res.Header.Values("Content-Digest")
	err = ValidateContentDigestHeader(responseContentDigest, &res.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate response digest")
}

// Same as TestRequestBinding17 but using Message
func TestMessageRequestBinding17(t *testing.T) {
	req := readRequest(httpreq11)
	reqContentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(reqContentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate request digest")

	res := readResponse(httpres9)
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, req))
	assert.NoError(t, err, "cannot create message")
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields().AddHeaders("@status", "content-digest", "content-type").
		AddRequestComponent("@authority").
		AddRequestComponent("@method").
		AddRequestComponent("@path").
		AddRequestComponent("content-digest")
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	sigBase, _, err := verifyDebug("reqres", *verifier2, msg)
	expected := `"@status": 503
"content-digest": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
"content-type": application/json
"@authority";req: example.com
"@method";req: POST
"@path";req: /foo
"content-digest";req: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
"@signature-params": ("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "content-digest";req);created=1618884479;keyid="test-key-ecc-p256"`
	assert.NoError(t, err, "verify response")
	assert.Equal(t, expected, sigBase, "Incorrect signature base for response")

	responseContentDigest := res.Header.Values("Content-Digest")
	err = ValidateContentDigestHeader(responseContentDigest, &res.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate response digest")
}

var httpreq12 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: origin.host.internal.example
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 18
Forwarded: for=192.0.2.123;host=example.com;proto=https
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256", proxy_sig=("@method" "@authority" "@path" "content-digest" "content-type" "content-length" "forwarded");created=1618884480;keyid="test-key-rsa";alg="rsa-v1_5-sha256";expires=1618884540
Signature: sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A==:, proxy_sig=:S6ZzPXSdAMOPjN/6KXfXWNO/f7V6cHm7BXYUh3YD/fRad4BCaRZxP+JH+8XY1I6+8Cy+CM5g92iHgxtRPz+MjniOaYmdkDcnL9cCpXJleXsOckpURl49GwiyUpZ10KHgOEe11sx3G2gxI8S0jnxQB+Pu68U9vVcasqOWAEObtNKKZd8tSFu7LB5YAv0RAGhB8tmpv7sFnIm9y+7X5kXQfi8NMaZaA8i2ZHwpBdg7a6CMfwnnrtflzvZdXAsD3LH2TwevU+/PBPv0B6NMNk93wUs/vfJvye+YuI87HU38lZHowtznbLVdp770I6VHR6WfgS9ddzirrswsE1w5o0LV/g==:

{"hello": "world"}
`

var httpreq13 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 18
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Signature-Input: sig1=("@method" "@authority" "@path" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-ecc-p256"
Signature: sig1=:X5spyd6CFnAG5QnDyHfqoSNICd+BUP4LYMz2Q0JXlb//4Ijpzp+kve2w4NIyqeAuM7jTDX+sNalzA8ESSaHD3A==:

{"hello": "world"}
`

// New in draft -17, signing the message components instead of the signature.
func TestMultipleSignatures17(t *testing.T) {
	req := readRequest(httpreq12)
	pubKey1, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "cannot parse ECC public key")
	verifier1, err := NewP256Verifier(*pubKey1, NewVerifyConfig().
		SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), Headers("@method", "@authority", "@path", "content-digest",
		"content-type", "content-length"))
	assert.NoError(t, err, "cannot create verifier1")
	_, err = verifyRequestDebug("sig1", *verifier1, req)
	assert.Error(t, err, "sig1 cannot be verified, because the proxy modified the authority field")

	pubKey2, err := parseRsaPublicKey(rsaPubKey)
	assert.NoError(t, err, "cannot parse RSA public key")
	verifier2, err := NewRSAVerifier(*pubKey2, NewVerifyConfig().
		SetVerifyCreated(false).SetRejectExpired(false), *NewFields().AddHeaders("@authority", "forwarded"))
	assert.NoError(t, err, "cannot create verifier2")
	_, err = verifyRequestDebug("proxy_sig", *verifier2, req)
	assert.NoError(t, err, "proxy signature not verified")

	req = readRequest(httpreq13)
	sigBase, err := verifyRequestDebug("sig1", *verifier1, req)
	assert.NotEmpty(t, sigBase)
	assert.NoError(t, err, "sig1 should verify for the original message that the proxy received")
}

// Same as TestMultipleSignatures17 but using Message
func TestMessageMultipleSignatures17(t *testing.T) {
	msg, err := NewMessage(NewMessageConfig().WithRequest(readRequest(httpreq12)))
	assert.NoError(t, err, "cannot create message")
	pubKey1, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "cannot parse ECC public key")
	verifier1, err := NewP256Verifier(*pubKey1, NewVerifyConfig().
		SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), Headers("@method", "@authority", "@path", "content-digest",
		"content-type", "content-length"))
	assert.NoError(t, err, "cannot create verifier1")
	_, _, err = verifyDebug("sig1", *verifier1, msg)
	assert.Error(t, err, "sig1 cannot be verified, because the proxy modified the authority field")

	pubKey2, err := parseRsaPublicKey(rsaPubKey)
	assert.NoError(t, err, "cannot parse RSA public key")
	verifier2, err := NewRSAVerifier(*pubKey2, NewVerifyConfig().
		SetVerifyCreated(false).SetRejectExpired(false), *NewFields().AddHeaders("@authority", "forwarded"))
	assert.NoError(t, err, "cannot create verifier2")
	_, _, err = verifyDebug("proxy_sig", *verifier2, msg)
	assert.NoError(t, err, "proxy signature not verified")

	msg, err = NewMessage(NewMessageConfig().WithRequest(readRequest(httpreq13)))
	assert.NoError(t, err, "cannot create message")
	sigBase, _, err := verifyDebug("sig1", *verifier1, msg)
	assert.NotEmpty(t, sigBase)
	assert.NoError(t, err, "sig1 should verify for the original message that the proxy received")
}

var httpreq14 = `POST /foo?param=Value&Pet=dog HTTP/1.1
Host: example.com
Date: Tue, 20 Apr 2021 02:07:55 GMT
Content-Digest: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
Content-Type: application/json
Content-Length: 18
Signature-Input: sig1=("@method" "@authority" "@path" "@query" "content-digest" "content-type" "content-length");created=1618884475;keyid="test-key-rsa-pss"
Signature: sig1=:mZuBiiKDzg+s8eJiMYc0GwSkyurjSbPX7xSKpYe7EcfolW3DUFRjlpneJoDkt5zNZo3N5tjn1e0sZZlBbrhHPhD9aQtE/qJPHrjwLUOY9eYtUWw261FXxpp2Dsqa9jeE1r0or4TGalZnEiNl5cNFv7ze8ox5G6TNNyam/3GeB2N8t8P56XOG03g50CsN/4QZGWs4AjJcD5gMzcQhq/9JoKDUJDbcEyIetxEYvQCjWKbSb4yBevGmYPWJ2ezfIFiwmUuvrs/Ab9tYzIjEw1hHP70RF67HSazjT+YsI2y5jpzjx8SerihGSNQwr57yQaTt4vK1eRDL2758LnsEYtO8lg==:

{"hello": "world"}
`

var httpres10 = `HTTP/1.1 503 Service Unavailable
Date: Tue, 20 Apr 2021 02:07:56 GMT
Content-Type: application/json
Content-Length: 62
Content-Digest: sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
Signature-Input: reqres=("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "@query";req "content-digest";req "content-type";req "content-length";req);created=1618884479;keyid="test-key-ecc-p256"
Signature: reqres=:C73J41GVKc+TYXbSobvZf0CmNcptRiWN+NY1Or0A36ISg6ymdRN6ZgR2QfrtopFNzqAyv+CeWrMsNbcV2Ojsgg==:

{"busy": true, "message": "Your call is very important to us"}
`

// Second test case from Sec. 2.4 of -17, with fixes from PR #2591
func TestRequestBindingSignedResponse17(t *testing.T) {
	req := readRequest(httpreq14)
	reqContentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(reqContentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate request digest")

	res := readResponse(httpres10)
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields().AddHeaders("@status", "content-digest", "content-type").
		AddRequestComponent("@authority").
		AddRequestComponent("@method").
		AddRequestComponent("@path").
		AddRequestComponent("@query").
		AddRequestComponent("content-digest")
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	sigBase, err := verifyResponseDebug("reqres", *verifier2, res, req)
	expected := `"@status": 503
"content-digest": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
"content-type": application/json
"@authority";req: example.com
"@method";req: POST
"@path";req: /foo
"@query";req: ?param=Value&Pet=dog
"content-digest";req: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
"content-type";req: application/json
"content-length";req: 18
"@signature-params": ("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "@query";req "content-digest";req "content-type";req "content-length";req);created=1618884479;keyid="test-key-ecc-p256"`

	assert.NoError(t, err, "verify response")
	assert.Equal(t, expected, sigBase, "Incorrect signature base for response")

	responseContentDigest := res.Header.Values("Content-Digest")
	err = ValidateContentDigestHeader(responseContentDigest, &res.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate response digest")
}

// makeHMACSignerVerifier builds a signer/verifier pair for signVerifyResponseCustomParams.
// The verifier uses SetVerifyCreated(false) so round-trips do not flake on clock skew
// (the signer still emits created by default; verification skips the created window check).
func makeHMACSignerVerifier(t *testing.T, signConfig *SignConfig, fields Fields) (*Signer, *Verifier) {
	t.Helper()
	key, _ := base64.StdEncoding.DecodeString("uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==")
	signer, err := NewHMACSHA256Signer(key, signConfig, fields)
	assert.NoError(t, err)
	verifier, err := NewHMACSHA256Verifier(key, NewVerifyConfig().SetVerifyCreated(false), fields)
	assert.NoError(t, err)
	return signer, verifier
}

// Helper function for the next block of tests
func signVerifyResponseCustomParams(t *testing.T, signConfig *SignConfig) (*MessageDetails, error) {
	t.Helper()
	fields := Headers("@status", "date", "content-type")
	signer, verifier := makeHMACSignerVerifier(t, signConfig, fields)
	res := readResponse(httpres2)
	sigInput, sig, err := SignResponse("sig1", *signer, res, nil)
	if err != nil {
		return nil, err
	}
	res2 := readResponse(httpres2)
	res2.Header.Add("Signature", sig)
	res2.Header.Add("Signature-Input", sigInput)
	msg, err := NewMessage(NewMessageConfig().WithResponse(res2, nil))
	assert.NoError(t, err)
	return msg.Verify("sig1", *verifier)
}

func TestCustomParamStringRoundTrip(t *testing.T) {
	config := NewSignConfig().AddCustomParam("x-foo", "bar")
	details, err := signVerifyResponseCustomParams(t, config)
	assert.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"x-foo": "bar"}, details.CustomParams)
}

func TestCustomParamInt64RoundTrip(t *testing.T) {
	config := NewSignConfig().AddCustomParam("x-num", int64(42))
	details, err := signVerifyResponseCustomParams(t, config)
	assert.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"x-num": int64(42)}, details.CustomParams)
}

func TestCustomParamBoolRoundTrip(t *testing.T) {
	config := NewSignConfig().AddCustomParam("x-flag", true)
	details, err := signVerifyResponseCustomParams(t, config)
	assert.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"x-flag": true}, details.CustomParams)
}

func TestCustomParamBytesRoundTrip(t *testing.T) {
	want := []byte{0x01, 0x02, 0xde, 0xad}
	config := NewSignConfig().AddCustomParam("x-blob", want)
	details, err := signVerifyResponseCustomParams(t, config)
	assert.NoError(t, err)
	got, ok := details.CustomParams["x-blob"].([]byte)
	assert.True(t, ok)
	assert.Equal(t, want, got)
}

func TestMultipleCustomParams(t *testing.T) {
	config := NewSignConfig().
		AddCustomParam("x-foo", "bar").
		AddCustomParam("x-num", int64(99)).
		AddCustomParam("x-blob", []byte{0xaa, 0xbb})
	details, err := signVerifyResponseCustomParams(t, config)
	assert.NoError(t, err)
	assert.Equal(t, "bar", details.CustomParams["x-foo"])
	assert.Equal(t, int64(99), details.CustomParams["x-num"])
	assert.Equal(t, []byte{0xaa, 0xbb}, details.CustomParams["x-blob"])
}

func TestCustomParamReservedNameRejected(t *testing.T) {
	config := NewSignConfig().AddCustomParam("created", "oops")
	_, err := signVerifyResponseCustomParams(t, config)
	assert.Error(t, err)
}

func TestCustomParamDuplicateNameRejected(t *testing.T) {
	config := NewSignConfig().
		AddCustomParam("x-foo", "first").
		AddCustomParam("x-foo", "second")
	_, err := signVerifyResponseCustomParams(t, config)
	assert.Error(t, err)
}

func TestCustomParamInvalidType(t *testing.T) {
	config := NewSignConfig().AddCustomParam("x-foo", 3.14)
	_, err := signVerifyResponseCustomParams(t, config)
	assert.Error(t, err)
}

func TestCustomParamInvalidName(t *testing.T) {
	config := NewSignConfig().AddCustomParam("INVALID", "val")
	_, err := signVerifyResponseCustomParams(t, config)
	assert.Error(t, err)
}

// TestGreaseSignatureMetadataParams checks SFV-style “grease”: unrecognized signature
// metadata parameters must be ignored for verification policy but preserved in
// @signature-params (via remashaled origSigParams). Unknown component parameters
// are not grease; see fields_security_test.go.
func TestGreaseSignatureMetadataParams(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		value interface{}
	}{
		{name: "string", key: "x-grease", value: "must-ignore"},
		{name: "bool", key: "x-grease-flag", value: true},
		{name: "int", key: "x-grease-n", value: int64(1)},
		{name: "bytes", key: "x-grease-b", value: []byte{0xde, 0xad}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := NewSignConfig().AddCustomParam(tc.key, tc.value)
			fields := Headers("@status", "date", "content-type")
			signer, verifier := makeHMACSignerVerifier(t, config, fields)
			res := readResponse(httpres2)
			sigInput, sig, err := SignResponse("sig1", *signer, res, nil)
			assert.NoError(t, err)
			assert.Contains(t, sigInput, tc.key)

			res2 := readResponse(httpres2)
			res2.Header.Add("Signature", sig)
			res2.Header.Add("Signature-Input", sigInput)
			// Verifier has no policy for the grease key: must still verify.
			err = VerifyResponse("sig1", *verifier, res2, nil)
			assert.NoError(t, err)

			msg, err := NewMessage(NewMessageConfig().WithResponse(res2, nil))
			assert.NoError(t, err)
			details, err := msg.Verify("sig1", *verifier)
			assert.NoError(t, err)
			assert.Equal(t, tc.value, details.CustomParams[tc.key])
		})
	}
}

// Same as TestRequestBindingSignedResponse17 but using Message
func TestMessageRequestBindingSignedResponse17(t *testing.T) {
	req := readRequest(httpreq14)
	reqContentDigest := req.Header.Values("Content-Digest")
	err := ValidateContentDigestHeader(reqContentDigest, &req.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate request digest")

	res := readResponse(httpres10)
	msg, err := NewMessage(NewMessageConfig().WithResponse(res, req))
	assert.NoError(t, err, "cannot create message")
	pubKey2, err := parseECPublicKeyFromPemStr(p256PubKey2)
	assert.NoError(t, err, "read pub key")
	fields2 := *NewFields().AddHeaders("@status", "content-digest", "content-type").
		AddRequestComponent("@authority").
		AddRequestComponent("@method").
		AddRequestComponent("@path").
		AddRequestComponent("@query").
		AddRequestComponent("content-digest")
	verifier2, err := NewP256Verifier(*pubKey2, NewVerifyConfig().SetVerifyCreated(false).SetKeyID("test-key-ecc-p256"), fields2)
	assert.NoError(t, err, "create verifier")
	sigBase, _, err := verifyDebug("reqres", *verifier2, msg)
	expected := `"@status": 503
"content-digest": sha-512=:0Y6iCBzGg5rZtoXS95Ijz03mslf6KAMCloESHObfwnHJDbkkWWQz6PhhU9kxsTbARtY2PTBOzq24uJFpHsMuAg==:
"content-type": application/json
"@authority";req: example.com
"@method";req: POST
"@path";req: /foo
"@query";req: ?param=Value&Pet=dog
"content-digest";req: sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
"content-type";req: application/json
"content-length";req: 18
"@signature-params": ("@status" "content-digest" "content-type" "@authority";req "@method";req "@path";req "@query";req "content-digest";req "content-type";req "content-length";req);created=1618884479;keyid="test-key-ecc-p256"`

	assert.NoError(t, err, "verify response")
	assert.Equal(t, expected, sigBase, "Incorrect signature base for response")

	responseContentDigest := res.Header.Values("Content-Digest")
	err = ValidateContentDigestHeader(responseContentDigest, &res.Body, []string{DigestSha512})
	assert.NoError(t, err, "validate response digest")
}
