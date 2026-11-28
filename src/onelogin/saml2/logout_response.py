# -*- coding: utf-8 -*-

""" OneLogin_Saml2_Logout_Response class


Logout Response class of SAML Python Toolkit.

"""

from onelogin.saml2 import compat
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.utils import OneLogin_Saml2_Utils, OneLogin_Saml2_Error, OneLogin_Saml2_ValidationError
from onelogin.saml2.xml_templates import OneLogin_Saml2_Templates
from onelogin.saml2.xml_utils import OneLogin_Saml2_XML


class OneLogin_Saml2_Logout_Response(object):
    """

    This class  handles a Logout Response. It Builds or parses a Logout Response object
    and validates it.

    """

    def __init__(self, settings, response=None):
        """
        Constructs a Logout Response object (Initialize params from settings
        and if provided load the Logout Response.

        Arguments are:
            * (OneLogin_Saml2_Settings)   settings. Setting data
            * (string)                    response. An UUEncoded SAML Logout
                                                    response from the IdP.
        """
        self._settings = settings
        self._error = None
        self.id = None

        if response is not None:
            self._logout_response = compat.to_string(OneLogin_Saml2_Utils.decode_base64_and_inflate(response, ignore_zip=True))
            self.document = OneLogin_Saml2_XML.to_etree(self._logout_response)
            self.id = self.document.get("ID", None)

    def get_issuer(self):
        """
        Gets the Issuer of the Logout Response Message
        :return: The Issuer
        :rtype: string
        """
        issuer = None
        issuer_nodes = self._query("/samlp:LogoutResponse/saml:Issuer")
        if len(issuer_nodes) == 1:
            issuer = OneLogin_Saml2_XML.element_text(issuer_nodes[0])
        return issuer

    def get_status(self):
        """
        Gets the Status
        :return: The Status
        :rtype: string
        """
        entries = self._query("/samlp:LogoutResponse/samlp:Status/samlp:StatusCode")
        if len(entries) == 0:
            return None
        status = entries[0].attrib["Value"]
        return status

    def is_valid(self, request_data, request_id=None, raise_exceptions=False):
        """
        Determines if the SAML LogoutResponse is valid
        :param request_id: The ID of the LogoutRequest sent by this SP to the IdP
        :type request_id: string

        :param raise_exceptions: Whether to return false on failure or raise an exception
        :type raise_exceptions: Boolean

        :return: Returns if the SAML LogoutResponse is or not valid
        :rtype: boolean
        """
        self._error = None
        try:
            idp_data = self._settings.get_idp_data()
            idp_entity_id = idp_data["entityId"]
            get_data = request_data.get("get_data") or dict()

            if self._settings.is_strict():
                res = OneLogin_Saml2_XML.validate_xml(self.document, "saml-schema-protocol-2.0.xsd", self._settings.is_debug_active())
                if isinstance(res, str):
                    raise OneLogin_Saml2_ValidationError("Invalid SAML Logout Request. Not match the saml-schema-protocol-2.0.xsd", OneLogin_Saml2_ValidationError.INVALID_XML_FORMAT)

            # Verify the signature before trusting the content of the message.
            # HTTP-Redirect carries a detached query-string signature while
            # HTTP-POST carries an enveloped XML ds:Signature node.
            if "Signature" in get_data and "SAMLResponse" in get_data:
                if not self.validate_query_signature(get_data, request_data):
                    raise OneLogin_Saml2_ValidationError(self._error or "Signature validation failed. Logout Response rejected", OneLogin_Saml2_ValidationError.INVALID_SIGNATURE)
            elif self.contains_xml_signature(self.document):
                if not self.validate_sign(self.document, self._settings):
                    raise OneLogin_Saml2_ValidationError("Signature validation failed. Logout Response rejected", OneLogin_Saml2_ValidationError.INVALID_SIGNATURE)
            elif OneLogin_Saml2_Utils.logout_signature_required(self._settings, "SAMLResponse"):
                raise OneLogin_Saml2_ValidationError("The Message of the Logout Response is not signed and the SP require it", OneLogin_Saml2_ValidationError.NO_SIGNED_MESSAGE)

            if self._settings.is_strict():
                # Check if the InResponseTo of the Logout Response matches the ID of the Logout Request (requestId) if provided
                in_response_to = self.get_in_response_to()
                if request_id is not None and in_response_to and in_response_to != request_id:
                    raise OneLogin_Saml2_ValidationError(
                        "The InResponseTo of the Logout Response: %s, does not match the ID of the Logout request sent by the SP: %s" % (in_response_to, request_id),
                        OneLogin_Saml2_ValidationError.WRONG_INRESPONSETO,
                    )

                # Check issuer
                issuer = self.get_issuer()
                if issuer is not None and issuer != idp_entity_id:
                    raise OneLogin_Saml2_ValidationError(
                        "Invalid issuer in the Logout Response (expected %(idpEntityId)s, got %(issuer)s)" % {"idpEntityId": idp_entity_id, "issuer": issuer},
                        OneLogin_Saml2_ValidationError.WRONG_ISSUER,
                    )

                current_url = OneLogin_Saml2_Utils.get_self_url_no_query(request_data)

                # Check destination
                destination = self.document.get("Destination", None)
                if destination:
                    if not OneLogin_Saml2_Utils.normalize_url(url=destination).startswith(OneLogin_Saml2_Utils.normalize_url(url=current_url)):
                        raise OneLogin_Saml2_ValidationError("The LogoutResponse was received at %s instead of %s" % (current_url, destination), OneLogin_Saml2_ValidationError.WRONG_DESTINATION)

            return True
        # pylint: disable=R0801
        except Exception as err:
            self._error = str(err)
            debug = self._settings.is_debug_active()
            if debug:
                print(err)
            if raise_exceptions:
                raise
            return False

    @classmethod
    def contains_xml_signature(cls, response):
        """
        Checks if the Logout Response contains an enveloped XML Signature node.

        :param response: Logout Response Message
        :type response: string|DOMDocument

        :return: True when a ds:Signature node is present
        :rtype: boolean
        """
        elem = OneLogin_Saml2_XML.to_etree(response)
        signature_nodes = OneLogin_Saml2_XML.query(elem, OneLogin_Saml2_Utils.LOGOUT_RESPONSE_SIGNATURE_XPATH)
        return len(signature_nodes) > 0

    @classmethod
    def validate_sign(cls, response, settings, raise_exceptions=False):
        """
        Validates the enveloped XML Signature of a Logout Response (HTTP-POST
        binding), using the same IdP certificate, fingerprint and multi-cert
        parameters used to validate SAML Responses.

        :param response: Logout Response Message
        :type response: string|DOMDocument

        :param settings: Setting data
        :type settings: OneLogin_Saml2_Settings

        :param raise_exceptions: Whether to return false on failure or raise an exception
        :type raise_exceptions: Boolean

        :return: If the signature is valid
        :rtype: boolean
        """
        try:
            idp_data = settings.get_idp_data()
            cert = settings.get_idp_cert()
            fingerprint = idp_data.get("certFingerprint", None)
            if fingerprint:
                fingerprint = OneLogin_Saml2_Utils.format_finger_print(fingerprint)
            fingerprintalg = idp_data.get("certFingerprintAlgorithm", None) or "sha1"

            multicerts = None
            if "x509certMulti" in idp_data and "signing" in idp_data["x509certMulti"] and idp_data["x509certMulti"]["signing"]:
                multicerts = idp_data["x509certMulti"]["signing"]

            return OneLogin_Saml2_Utils.validate_sign(
                response,
                cert=cert,
                fingerprint=fingerprint,
                fingerprintalg=fingerprintalg,
                debug=settings.is_debug_active(),
                xpath=OneLogin_Saml2_Utils.LOGOUT_RESPONSE_SIGNATURE_XPATH,
                multicerts=multicerts,
                raise_exceptions=True,
            )
        except Exception:
            if raise_exceptions:
                raise
            return False

    def validate_query_signature(self, get_data, request_data=None, raise_exceptions=False):
        """
        Validates the detached Signature of a Logout Response received via
        HTTP-Redirect binding, recomputing the signed query string
        (SAMLResponse[&RelayState]&SigAlg) and checking it against the IdP cert.

        :param get_data: The query string parameters of the Request
        :type get_data: dict

        :param request_data: The full Request data (used to honor the raw query
                             string and lowercase urlencoding options)
        :type request_data: dict

        :param raise_exceptions: Whether to return false on failure or raise an exception
        :type raise_exceptions: Boolean

        :return: If the signature is valid
        :rtype: boolean
        """
        self._error = None
        try:
            request_data = request_data or {}
            if "Signature" not in get_data:
                raise OneLogin_Saml2_ValidationError("The Message of the Logout Response is not signed and the SP require it", OneLogin_Saml2_ValidationError.NO_SIGNED_MESSAGE)

            sign_alg = get_data.get("SigAlg", OneLogin_Saml2_Constants.RSA_SHA1)
            if isinstance(sign_alg, bytes):
                sign_alg = sign_alg.decode("utf8")

            security = self._settings.get_security_data()
            if security.get("rejectDeprecatedAlgorithm", False) and sign_alg in OneLogin_Saml2_Constants.DEPRECATED_ALGORITHMS:
                raise OneLogin_Saml2_ValidationError("Deprecated signature algorithm found: %s" % sign_alg, OneLogin_Saml2_ValidationError.DEPRECATED_SIGNATURE_METHOD)

            query_string = request_data.get("query_string")
            if query_string and request_data.get("validate_signature_from_qs"):
                signed_query = self._build_sign_query_from_qs(query_string, "SAMLResponse")
            else:
                lowercase_urlencoding = request_data.get("lowercase_urlencoding", False)
                signed_query = self._build_sign_query(get_data["SAMLResponse"], get_data.get("RelayState"), sign_alg, "SAMLResponse", lowercase_urlencoding)

            signature = OneLogin_Saml2_Utils.b64decode(get_data["Signature"])

            idp_data = self._settings.get_idp_data()
            multicerts = None
            if "x509certMulti" in idp_data and "signing" in idp_data["x509certMulti"] and idp_data["x509certMulti"]["signing"]:
                multicerts = idp_data["x509certMulti"]["signing"]

            if multicerts:
                for cert in multicerts:
                    if OneLogin_Saml2_Utils.validate_binary_sign(signed_query, signature, cert, sign_alg, self._settings.is_debug_active()):
                        return True
                raise OneLogin_Saml2_ValidationError("Signature validation failed. Logout Response rejected", OneLogin_Saml2_ValidationError.INVALID_SIGNATURE)

            cert = self._settings.get_idp_cert()
            if not cert:
                raise OneLogin_Saml2_Error("In order to validate the sign on the Logout Response, the x509cert of the IdP is required", OneLogin_Saml2_Error.CERT_NOT_FOUND)
            if not OneLogin_Saml2_Utils.validate_binary_sign(signed_query, signature, cert, sign_alg, self._settings.is_debug_active()):
                raise OneLogin_Saml2_ValidationError("Signature validation failed. Logout Response rejected", OneLogin_Saml2_ValidationError.INVALID_SIGNATURE)
            return True
        except Exception as err:
            self._error = str(err)
            if raise_exceptions:
                raise
            return False

    @staticmethod
    def _build_sign_query(saml_data, relay_state, algorithm, saml_type, lowercase_urlencoding=False):
        """
        Build the canonical query string that is signed on the HTTP-Redirect binding.
        """
        sign_data = ["%s=%s" % (saml_type, OneLogin_Saml2_Utils.escape_url(saml_data, lowercase_urlencoding))]
        if relay_state is not None:
            sign_data.append("RelayState=%s" % OneLogin_Saml2_Utils.escape_url(relay_state, lowercase_urlencoding))
        sign_data.append("SigAlg=%s" % OneLogin_Saml2_Utils.escape_url(algorithm, lowercase_urlencoding))
        return "&".join(sign_data)

    @staticmethod
    def _build_sign_query_from_qs(query_string, saml_type):
        """
        Build the signed query string preserving the raw encoding of the
        original request URL, joining the parts in the canonical order.
        """
        args = ("%s=" % saml_type, "RelayState=", "SigAlg=")
        parts = query_string.split("&")
        return "&".join(part for arg in args for part in parts if part.startswith(arg))

    def _query(self, query):
        """
        Extracts a node from the Etree (Logout Response Message)
        :param query: Xpath Expression
        :type query: string
        :return: The queried node
        :rtype: Element
        """
        return OneLogin_Saml2_XML.query(self.document, query)

    def build(self, in_response_to, status=OneLogin_Saml2_Constants.STATUS_SUCCESS):
        """
        Creates a Logout Response object.
        :param in_response_to: InResponseTo value for the Logout Response.
        :type in_response_to: string
        :param: status: The status of the response
        :type: status: string
        """
        sp_data = self._settings.get_sp_data()

        self.id = self._generate_request_id()

        issue_instant = OneLogin_Saml2_Utils.parse_time_to_SAML(OneLogin_Saml2_Utils.now())

        logout_response = OneLogin_Saml2_Templates.LOGOUT_RESPONSE % {
            "id": self.id,
            "issue_instant": issue_instant,
            "destination": self._settings.get_idp_slo_response_url(),
            "in_response_to": in_response_to,
            "entity_id": sp_data["entityId"],
            "status": status,
        }

        self._logout_response = logout_response

    def get_in_response_to(self):
        """
        Gets the ID of the LogoutRequest which this response is in response to
        :returns: ID of LogoutRequest this LogoutResponse is in response to or None if it is not present
        :rtype: str
        """
        return self.document.get("InResponseTo")

    def get_response(self, deflate=True):
        """
        Returns a Logout Response object.
        :param deflate: It makes the deflate process optional
        :type: bool
        :return: Logout Response maybe deflated and base64 encoded
        :rtype: string
        """
        if deflate:
            response = OneLogin_Saml2_Utils.deflate_and_base64_encode(self._logout_response)
        else:
            response = OneLogin_Saml2_Utils.b64encode(self._logout_response)
        return response

    def get_error(self):
        """
        After executing a validation process, if it fails this method returns the cause
        """
        return self._error

    def get_xml(self):
        """
        Returns the XML that will be sent as part of the response
        or that was received at the SP
        :return: XML response body
        :rtype: string
        """
        return self._logout_response

    def _generate_request_id(self):
        """
        Generate an unique logout response ID.
        """
        return OneLogin_Saml2_Utils.generate_unique_id()
