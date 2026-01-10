#!/usr/bin/python3

from typing import Dict, Any, Optional
import requests
import random
import string
import uuid

def print_error_message(error: Dict[str, Any]) -> None:
    print(f"[-] Error: {error.get('code')}\n[*] Message: {error.get('message')}")
    exit(1)

class AuthResponse:
    def __init__(self, success: bool, data: Optional[Dict[str, Any]], error: Optional[Dict[str, Any]], meta: Optional[Dict[str, Any]]):
        self.success = success
        self.data = data
        self.error = error
        self.meta = meta

    def __repr__(self) -> str:
        return f"AuthResponse: success={self.success} data={self.data} error={self.error} meta={self.meta}"

    @staticmethod
    def from_json(res: Dict[str, Any]):
        success = bool(res["success"])
        if res.get("data") is not None:
            data: Optional[Dict[str, Any]] = dict(res["data"])
        else:
            data = None

        if res.get("error") is not None:
            error: Optional[Dict[str, Any]] = dict(res["error"])
        else:
            error = None

        if res.get("meta") is not None:
            meta: Optional[Dict[str, Any]] = dict(res["meta"])
        else:
            meta = None

        return AuthResponse(success=success, data=data, error=error, meta=meta)


class AuthFlow:
    def __init__(self, email: str, phone: str, password: str, device_id: str, device_name: str):
        self.base_auth_url = "http://localhost:8080"
        self.email = email
        self.phone = phone
        self.password = password
        self.device_id = device_id
        self.device_name = device_name

        self.user_id = ""
        self.request_id = ""
        self.verification_token = ""

    def __repr__(self) -> str:
        return f"AuthFlow: email={self.email}, password={self.password}, phone={self.phone}, device_id={self.device_id}, device_name={self.device_name}"

    def make_post_request(self, endpoint: str, headers: Optional[Dict[str, str]], body: Dict[str, Any]) -> requests.Response:
        response = requests.post(
            url=f"{self.base_auth_url}{endpoint}",
            headers=headers,
            json=body
        )
        return response


    def register(self):
        referral_code: str = "".join(random.choices(string.ascii_uppercase + string.digits, k=8))
        body: Dict[str, str] = {
            "email": self.email,
            "phone": self.phone,
            "password": self.password,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "referral_code": referral_code
        }

        response = self.make_post_request(endpoint="/auth/register", body=body, headers=None)
        auth_response = AuthResponse.from_json(response.json())

        if not auth_response.success:
            if (auth_response.error != None) or (auth_response.error != {}):
                assert auth_response.error is not None
                print_error_message(auth_response.error)

        elif (auth_response.data != None) or (auth_response.data != {}):
            assert auth_response.data is not None
            print(f"[*] Got user id: {auth_response.data.get('user_id')}")
            self.user_id = auth_response.data.get('user_id')

    def login(self):
        body: Dict[str, str] = {
            "email": self.email,
            "phone": self.phone,
            "password": self.password,
            "device_id": self.device_id,
            "device_name": self.device_name
        }

        response = self.make_post_request(endpoint="/auth/login", body=body, headers=None)
        auth_response = AuthResponse.from_json(response.json())

        if not auth_response.success:
            if (auth_response.error != None) or (auth_response.error != {}):
                assert auth_response.error is not None
                print_error_message(auth_response.error)

        elif (auth_response.data != None) or (auth_response.data != {}):
            assert auth_response.data is not None
            print(f"[*] Got verification method: {auth_response.data.get('verification_method')}")
            if auth_response.data.get("verification_method") == "OTP":
                print(f"[*] Got request id: {auth_response.data.get('request_id')}")
                self.request_id = auth_response.data.get('request_id')

            print(f"[*] Got verification token: {auth_response.data.get('verification_token')}")
            self.verification_token = auth_response.data.get('verification_token')

    def verify_otp(self):
        otp = input("Enter the OTP code => ")

        assert self.user_id is not None
        assert self.request_id is not None
        assert self.verification_token is not None

        body: Dict[str, str] = {
            "otp": otp.strip(),
            "user_id": self.user_id,
            "device_id": self.device_id,
            "request_id": self.request_id,
            "purpose": "login"
        }

        headers = {
            "Authorization": f"Bearer {self.verification_token}"
        }

        response = self.make_post_request(endpoint="/auth/otp/verify", body=body, headers=headers)
        auth_response = AuthResponse.from_json(response.json())

        print(auth_response)


auth_flow = AuthFlow(email="test@test.com", password="P@$$w0rd", phone="+2349012345678", device_id=str(uuid.uuid4()), device_name="Pixel 10 Pro")
print(auth_flow)
auth_flow.register()
auth_flow.login()
auth_flow.verify_otp()
