#!/usr/bin/env python3
__author__ = "Cas de Reuver"
__copyright__ = "Copyright (C) 2017 Cas de Reuver"
__license__ = "GPLv3"
__version__ = "1.1"

import base64
import hashlib
import hmac
import os
import sys

import requests
import urllib3
from lxml import etree

URL = "https://activation.sls.microsoft.com/BatchActivation/BatchActivation.asmx"
TIMEOUT = 30

SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
XSD_NS = "http://www.w3.org/2001/XMLSchema"
REQUEST_NS = "http://www.microsoft.com/DRM/SL/BatchActivationRequest/1.0"
RESPONSE_NS = "http://www.microsoft.com/DRM/SL/BatchActivationResponse/1.0"
SERVICE_NS = "http://www.microsoft.com/BatchActivationService"

BPrivateKey = bytes([
    0xfe, 0x31, 0x98, 0x75, 0xfb, 0x48, 0x84, 0x86, 0x9c, 0xf3, 0xf1, 0xce, 0x99, 0xa8, 0x90, 0x64,
    0xab, 0x57, 0x1f, 0xca, 0x47, 0x04, 0x50, 0x58, 0x30, 0x24, 0xe2, 0x14, 0x62, 0x87, 0x79, 0xa0
])


def build_activation_request(serial):
    root = etree.Element("ActivationRequest", xmlns=REQUEST_NS)
    etree.SubElement(root, "VersionNumber").text = "2.0"
    etree.SubElement(root, "RequestType").text = "2"
    request = etree.SubElement(etree.SubElement(root, "Requests"), "Request")
    etree.SubElement(request, "PID").text = str(serial)

    return etree.tostring(root).decode("utf-8").encode("utf-16-le")


def build_xml(serial):
    byte_xml = build_activation_request(serial)
    digest = hmac.new(BPrivateKey, byte_xml, digestmod=hashlib.sha256).digest()

    envelope = etree.Element("{%s}Envelope" % SOAP_NS,
                             nsmap={"soap": SOAP_NS, "xsi": XSI_NS, "xsd": XSD_NS})
    body = etree.SubElement(envelope, "{%s}Body" % SOAP_NS)
    batch = etree.SubElement(body, "{%s}BatchActivate" % SERVICE_NS, nsmap={None: SERVICE_NS})
    request = etree.SubElement(batch, "{%s}request" % SERVICE_NS)
    etree.SubElement(request, "{%s}Digest" % SERVICE_NS).text = base64.b64encode(digest).decode("ascii")
    etree.SubElement(request, "{%s}RequestXml" % SERVICE_NS).text = base64.b64encode(byte_xml).decode("ascii")

    return etree.tostring(envelope, xml_declaration=True, encoding="utf-8")


def do_request(xmldata):
    headers = {
        "SOAPAction": SERVICE_NS + "/BatchActivate",
        "Content-Type": 'text/xml; charset="utf-8"',
    }
    # The activation service chains to "Microsoft Root Certificate Authority 2011",
    # which is not in the public CA bundles. Point MAK_CA_BUNDLE at a PEM file
    # containing that root to enable verification.
    ca_bundle = os.environ.get("MAK_CA_BUNDLE")
    if ca_bundle:
        verify = ca_bundle
    else:
        verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    response = requests.post(URL, data=xmldata, headers=headers, verify=verify, timeout=TIMEOUT)
    response.raise_for_status()
    return response


def parse_xml(result):
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    try:
        root = etree.fromstring(result, parser)
        response = root.find(".//{%s}ResponseXml" % SERVICE_NS)
        parsed = etree.fromstring(response.text.encode("utf-16"), parser)
        activations = parsed.find(".//{%s}ActivationRemaining" % RESPONSE_NS)
        return int(activations.text)
    except (etree.XMLSyntaxError, AttributeError, TypeError, ValueError):
        return None


def get_remaining(serial):
    return parse_xml(do_request(build_xml(serial)).content)


def main():
    if len(sys.argv) < 2:
        print("python3 mak.py [key_id]")
        sys.exit(3)

    print(get_remaining(sys.argv[1]))


if __name__ == "__main__":
    main()
