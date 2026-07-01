import hmac
import os
import pprint

from flask import Flask, request
from jose import JWTError, jwt
from markupsafe import escape

app = Flask(__name__, static_url_path="/", static_folder="public")

SECRET_HEADER = "X-Perc-App-Secret"
# Only symmetric HMAC is expected; pin it so the token's own header can't
# select a different (or weaker) algorithm.
ALLOWED_ALGORITHMS = ["HS256"]
SHOW_TOKEN_HTML = """
    <h1>jwt</h1>
    <pre>{token}</pre>
    <h1>decoded</h1>
    <pre>{decoded_token}</pre>
"""
SHOW_INVALID_TOKEN_HTML = """
    <h1>invalid jwt</h1>
    <pre>{token}</pre>
"""


def get_app_secret():
    return os.environ.get("APP_SECRET")


@app.route("/top_nav", methods=["GET"])
@app.route("/campaign", methods=["GET"])
@app.route("/content", methods=["GET"])
@app.route("/asset", methods=["GET"])
@app.route("/request", methods=["GET"])
@app.route("/task", methods=["GET"])
@app.route("/settings", methods=["GET"])
def echo_jwt():
    app_secret = get_app_secret()
    token = request.args.get("jwt")

    if not app_secret:
        return "No APP_SECRET defined"
    if not token:
        return "No JWT found in request"

    try:
        payload = jwt.decode(
            token,
            app_secret,
            algorithms=ALLOWED_ALGORITHMS,
            options={"verify_aud": False},
        )
    except JWTError:
        # token is attacker-controlled and reflected into the response, so it
        # MUST be HTML-escaped to prevent reflected XSS.
        return SHOW_INVALID_TOKEN_HTML.format(token=escape(token))

    return SHOW_TOKEN_HTML.format(
        token=escape(token),
        decoded_token=escape(pprint.pformat(payload, indent=4)),
    )


@app.route("/install", methods=["POST"])
@app.route("/uninstall", methods=["POST"])
@app.route("/enable", methods=["POST"])
@app.route("/disable", methods=["POST"])
@app.route("/update", methods=["POST"])
@app.route("/upgrade", methods=["POST"])
def lifecycle_callback():
    header_secret = request.headers.get(SECRET_HEADER)
    app_secret = get_app_secret()
    if not app_secret:
        print("Cannot validate request, no APP_SECRET environment variable defined")
    elif not header_secret or not hmac.compare_digest(header_secret, app_secret):
        print(
            "WARNING! This request may not have come from Percolate, the "
            "X-Perc-App-Secret header value does not match the APP_SECRET environment "
            "variable!"
        )

    message = '"{}" lifecycle callback endpoint called with data: \n{}'.format(
        request.path, request.get_json()
    )
    print(message)
    return "{}\n".format(message)


@app.route("/")
def hello():
    return "hi\n"


if __name__ == "__main__":
    # Never default to the Werkzeug debugger in a network-exposed app (the
    # README walks users through exposing this via ngrok). Opt in explicitly.
    debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(debug=debug, port=8000)
