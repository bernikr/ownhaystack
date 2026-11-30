# SPDX-FileCopyrightText: 2024 bernikr <me@berni.kr>
#
# SPDX-License-Identifier: MIT

import datetime as dt
import io
import json
import os
import sys
import time
import traceback
from json import JSONDecodeError
from pathlib import Path
from typing import Any, Literal

import paho.mqtt.client as mqtt
import requests
import urllib3
from dotenv import load_dotenv
from paho.mqtt.enums import CallbackAPIVersion
lazy from paho.mqtt.properties import Properties
lazy from paho.mqtt.reasoncodes import ReasonCode

from ownhaystack.airtag_crypto import decrypt_report, load_keys
from ownhaystack.findmy_reports import FINDMY_FETCH_URL, build_fetch_request, parse_fetch_response
from ownhaystack.pypush_gsa_icloud import AppleHeaders

load_dotenv()
VERSION = os.environ.get("VERSION", "unspecified")
TRUSTED_DEVICE = bool(os.environ.get("TRUSTED_DEVICE"))
APPLE_USERNAME = os.environ["APPLE_USERNAME"]
APPLE_PASSWORD = os.environ["APPLE_PASSWORD"]
ANISETTE_URL = os.environ.get("ANISETTE_URL")
MQTT_TOPIC_PREFIX = os.environ.get("MQTT_TOPIC", "owntracks/haystack/")
MQTT_SERVER = os.environ["MQTT_SERVER"]
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
MQTT_USERNAME = os.environ.get("MQTT_USERNAME")
MQTT_PASSWORD = os.environ.get("MQTT_PASSWORD")
MQTT_TLS = os.environ.get("MQTT_TLS", "FALSE").upper()
REFRESH_INTERVAL = int(os.environ.get("REFRESH_INTERVAL", "5")) * 60
AUTH_FILE = Path(os.environ.get("AUTH_FILE", Path.cwd() / "data/auth.json"))
KEY_FOLDER = Path(os.environ.get("KEY_FOLDER", Path.cwd() / "data/keys"))


def get_auth(
    apple_headers: AppleHeaders,
    *,
    regenerate: bool = False,
    second_factor: Literal["sms", "trusted_device"] = "sms",
) -> tuple[str, str]:
    if AUTH_FILE.exists() and not regenerate:
        credentials = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        return str(credentials["dsid"]), str(credentials["searchPartyToken"])

    mobileme = apple_headers.icloud_login_mobileme(
        username=APPLE_USERNAME,
        password=APPLE_PASSWORD,
        second_factor=second_factor,
    )
    status = mobileme.get("status")
    if status != 0:
        msg = f"Apple ID login failed with status {status}: {mobileme.get('status-message')}"
        raise Exception(msg)

    try:
        token = mobileme["delegates"]["com.apple.mobileme"]["service-data"]["tokens"]["searchPartyToken"]
    except (KeyError, TypeError) as e:
        msg = "Apple ID login response did not contain a search party token"
        raise ValueError(msg) from e

    dsid = str(mobileme["dsid"])
    token = str(token)
    AUTH_FILE.write_text(
        json.dumps({"dsid": dsid, "searchPartyToken": token}),
        encoding="utf-8",
    )
    return dsid, token


def download_reports(tag_ids: list[str], days: int = 7) -> list[dict[str, Any]]:
    unix_epoch = int(dt.datetime.now(tz=dt.UTC).timestamp())
    startdate = unix_epoch - (60 * 60 * 24 * days)
    data = build_fetch_request(tag_ids, startdate * 1000, unix_epoch * 1000)

    ah = AppleHeaders(ANISETTE_URL)
    auth = get_auth(ah, second_factor="trusted_device" if TRUSTED_DEVICE else "sms")
    headers = ah.generate_anisette_headers()

    print(f"making request to FindMy Network for {len(tag_ids)} keys")
    r = requests.post(
        FINDMY_FETCH_URL,
        auth=auth,
        headers=headers,
        json=data,
        timeout=10,
    )
    if r.status_code == requests.codes.unauthorized:
        print("Got 401 Unauthorized from Server try logging in again (might require 2fa agian)")
        get_auth(ah, regenerate=True)
    if r.status_code != requests.codes.ok:
        msg = f"FindMy request failed with status {r.status_code}"
        raise Exception(msg)
    try:
        body = r.json()
    except ValueError as e:
        msg = f"Could not parse FindMy response: {e}"
        raise ValueError(msg) from e
    res = parse_fetch_response(body)
    print(f"got {len(res)} results")
    return res


def main() -> None:  # ruff: ignore[complex-structure]
    last_timestamps = {}

    def on_message(client: mqtt.Client, userdata: Any, msg: mqtt.MQTTMessage) -> None:  # ruff: ignore[any-type, unused-function-argument]
        try:
            report = json.loads(msg.payload)
            name = msg.topic.split("/")[-1]
            last_timestamps[name] = int(report.get("tst", 0))
        except JSONDecodeError, ValueError:
            return

    def on_connect(
        client: mqtt.Client,  # ruff: ignore[unused-function-argument]
        userdata: Any,  # ruff: ignore[any-type, unused-function-argument]
        flags: dict[str, Any],  # ruff: ignore[unused-function-argument]
        reason_code: ReasonCode,
        properties: Properties | None,  # ruff: ignore[unused-function-argument]
    ) -> None:
        if reason_code != "Success":
            msg = f"MQTT Connection Error: {reason_code}"
            raise Exception(msg)
        print("Connected to MQTT server")

    mqttc = mqtt.Client(CallbackAPIVersion.VERSION2)
    mqttc.on_message = on_message
    mqttc.on_connect = on_connect
    mqttc.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)
    if MQTT_TLS == "TRUE":
        mqttc.tls_set()
    mqttc.connect(MQTT_SERVER, MQTT_PORT, 60)
    mqttc.subscribe(MQTT_TOPIC_PREFIX + "#")
    mqttc.loop_start()
    time.sleep(1)
    mqttc.unsubscribe(MQTT_TOPIC_PREFIX + "#")

    print(f"Stopped Listening to MQTT messages, got {len(last_timestamps)} last timestamps")

    keys, names = load_keys(KEY_FOLDER)
    enc_reports = download_reports(list(keys.keys()))
    reports = []
    for r in enc_reports:
        key = keys.get(r["id"])
        name = names.get(r["id"])
        if key is None or name is None:
            print("skipping report for an unknown advertisement key")
            continue
        try:
            report = decrypt_report(r["payload"], key)
        except Exception as e:  # ruff: ignore[blind-except]
            print(f"skipping undecryptable report for {name}: {e}")
            continue
        # v2 no longer returns datePublished, so use the report's own timestamp.
        report |= {"created_at": report["tst"], "_type": "location"}
        reports.append((name, report))
    reports.sort(key=lambda r: r[1]["tst"])
    for name, report in reports:
        if report["tst"] > last_timestamps.get(name, 0):
            msg = mqttc.publish(MQTT_TOPIC_PREFIX + name, json.dumps(report), 2, retain=True)
            msg.wait_for_publish()
            print(f"Published {name} with tst {report['tst']}")
    mqttc.disconnect()
    mqttc.loop_stop()
    print("Disconnected from MQTT server")


def run() -> None:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(line_buffering=True)
    print(f"Ownhaystack {VERSION}")

    retries = 0
    retry_waits = [5] * 5 + [10] * 3 + [30] * 3 + [60] * 3 + [5 * 60] * 3 + [10 * 60] * 3
    while True:
        try:
            main()
            retries = 0
            print(f"Sleeping for {REFRESH_INTERVAL}s...")
            time.sleep(REFRESH_INTERVAL)
        except Exception as e:  # ruff: ignore[blind-except]
            print(f"Encountered exception: {e}")
            traceback.print_exc()
            retries += 1
            seconds = retry_waits[min(retries, len(retry_waits) - 1)]
            print(f"Retrying #{retries} after {seconds} seconds")
            time.sleep(seconds)
