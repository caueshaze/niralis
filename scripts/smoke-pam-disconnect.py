#!/usr/bin/env python3
"""Exercise a Niralis PAM disconnect without sending a user password.

Run this helper as the configured greeter account. It starts a login using a
bounded placeholder, waits for the first PAM prompt, closes that connection,
then proves a stale prompt response is rejected on a fresh connection.
"""

import argparse
import json
import socket
import sys

PROTOCOL_VERSION = 2
PLACEHOLDER_SECRET = "disconnect-smoke-placeholder"


def send_line(stream, value):
    stream.sendall(json.dumps(value, separators=(",", ":")).encode() + b"\n")


def read_line(stream):
    data = bytearray()
    while True:
        chunk = stream.recv(1)
        if not chunk:
            raise RuntimeError("unexpected EOF while reading daemon response")
        if chunk == b"\n":
            return json.loads(data)
        data.extend(chunk)
        if len(data) > 65536:
            raise RuntimeError("daemon response exceeded frame limit")


def connect_and_handshake(socket_path):
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.connect(socket_path)
    send_line(stream, {"protocol_version": PROTOCOL_VERSION, "message_type": "handshake"})
    hello = read_line(stream)
    if hello.get("protocol_version") != PROTOCOL_VERSION:
        raise RuntimeError("daemon returned an incompatible handshake")
    return stream, hello


def resolve_session(socket_path, requested):
    stream, hello = connect_and_handshake(socket_path)
    try:
        payload = {"type": "get_sessions"}
        send_line(stream, {
            "protocol_version": PROTOCOL_VERSION,
            "message_type": "get_sessions",
            "connection_id": hello["connection_id"],
            "connection_epoch": hello["connection_epoch"],
            "request_id": 1,
            "sequence": 1,
            "seat": hello["seat"],
            "payload_len": len(json.dumps(payload, separators=(",", ":")).encode()),
            "payload": payload,
        })
        reply = read_line(stream)
        if reply.get("request_id") != 1 or reply.get("connection_epoch") != hello["connection_epoch"]:
            raise RuntimeError("invalid catalog response binding")
        result = reply.get("result", {})
        if result.get("type") != "sessions" or not isinstance(result.get("sessions"), list):
            raise RuntimeError("catalog request failed")
        sessions = result["sessions"]
        matches = [item for item in sessions if item.get("id") == requested]
        if not matches:
            matches = [item for item in sessions if item.get("name", "").casefold() == requested.casefold()]
        if len(matches) != 1 or not isinstance(matches[0].get("id"), str) or not matches[0]["id"]:
            raise RuntimeError("requested session missing or ambiguous in catalog")
        return matches[0]["id"]
    finally:
        stream.close()


def login_payload(username, session):
    return {
        "type": "login",
        "username": username,
        "session": session,
        "secret": PLACEHOLDER_SECRET,
    }


def login_envelope(hello, username, session):
    payload = login_payload(username, session)
    return {
        "protocol_version": PROTOCOL_VERSION,
        "message_type": "login",
        "connection_id": hello["connection_id"],
        "connection_epoch": hello["connection_epoch"],
        "request_id": 1,
        "sequence": 1,
        "seat": hello["seat"],
        "payload_len": len(json.dumps(payload, separators=(",", ":")).encode()),
        "payload": payload,
    }


def stale_response(prompt):
    response = {"Secret": "not-a-password"}
    return {
        "protocol_version": PROTOCOL_VERSION,
        "message_type": "pam_prompt_response",
        "connection_id": prompt["connection_id"],
        "connection_epoch": prompt["connection_epoch"],
        "seat": prompt["seat"],
        "request_id": prompt["request_id"],
        "transaction_id": prompt["transaction_id"],
        "conversation_id": prompt["conversation_id"],
        "prompt_id": prompt["prompt_id"],
        "sequence": prompt["sequence"],
        "style": prompt["style"],
        "payload_len": len(json.dumps(response, separators=(",", ":")).encode()),
        "response": response,
    }


def prompt_response(prompt, response):
    return {
        "protocol_version": PROTOCOL_VERSION,
        "message_type": "pam_prompt_response",
        "connection_id": prompt["connection_id"],
        "connection_epoch": prompt["connection_epoch"],
        "seat": prompt["seat"],
        "request_id": prompt["request_id"],
        "transaction_id": prompt["transaction_id"],
        "conversation_id": prompt["conversation_id"],
        "prompt_id": prompt["prompt_id"],
        "sequence": prompt["sequence"],
        "style": prompt["style"],
        "payload_len": len(json.dumps(response, separators=(",", ":")).encode()),
        "response": response,
    }


def wait_for_secret_prompt(stream, username):
    for _ in range(8):
        prompt = read_line(stream)
        if prompt.get("message_type") != "pam_prompt":
            result = prompt.get("result")
            variants = sorted(result) if isinstance(result, dict) else []
            result_type = result.get("type") if isinstance(result, dict) else None
            result_message = result.get("message") if isinstance(result, dict) else None
            raise RuntimeError(
                "expected a PAM prompt envelope; "
                f"received message_type={prompt.get('message_type')!r} "
                f"top_level_keys={sorted(prompt)} result_variants={variants} "
                f"result_type={result_type!r} result_message={result_message!r}"
            )
        style = prompt.get("style")
        if style == "prompt_echo_off":
            return prompt
        if style == "prompt_echo_on":
            response = {"Text": username}
        elif style in ("informational", "error"):
            response = "None"
        else:
            raise RuntimeError("received an unknown PAM prompt style")
        send_line(stream, prompt_response(prompt, response))
    raise RuntimeError("PAM conversation exceeded the bounded pre-secret prompt count")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", default="/run/niralis/niralisd.sock")
    parser.add_argument("--user", required=True)
    parser.add_argument("--session", default="niri")
    args = parser.parse_args()

    session_id = resolve_session(args.socket, args.session)
    stream, hello = connect_and_handshake(args.socket)
    send_line(stream, login_envelope(hello, args.user, session_id))
    prompt = wait_for_secret_prompt(stream, args.user)
    print("received PAM prompt; closing connection without a response")
    stream.close()

    retry, _ = connect_and_handshake(args.socket)
    send_line(retry, stale_response(prompt))
    retry.settimeout(2)
    try:
        if retry.recv(1):
            raise RuntimeError("daemon accepted data for the stale PAM conversation")
    except socket.timeout as error:
        raise RuntimeError("daemon did not reject the stale PAM response") from error
    finally:
        retry.close()
    print("stale PAM response rejected after reconnect")

    fresh, fresh_hello = connect_and_handshake(args.socket)
    send_line(fresh, login_envelope(fresh_hello, args.user, session_id))
    wait_for_secret_prompt(fresh, args.user)
    fresh.close()
    print("fresh connection started a new PAM conversation and was closed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as error:
        print(f"smoke-pam-disconnect: {error}", file=sys.stderr)
        raise SystemExit(1)
