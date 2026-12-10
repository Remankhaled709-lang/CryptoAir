import os
from flask import Flask, jsonify, render_template

try:
    from citizen.zero_knowledge import (
        Q,
        calculate_response,
        generate_challenge,
        generate_commitment,
        generate_holder_keys,
        verify_proof,
    )
except ImportError:
    from zero_knowledge import (
        Q,
        calculate_response,
        generate_challenge,
        generate_commitment,
        generate_holder_keys,
        verify_proof,
    )

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_DIR = os.path.join(BASE_DIR, "templates")
app = Flask(__name__, template_folder=TEMPLATE_DIR if os.path.isdir(TEMPLATE_DIR) else "templates")

x, y = generate_holder_keys()


@app.route("/")
def home():
    return render_template("citizen.html")


@app.route("/generate", methods=["POST"])
def generate():
    global x, y
    x, y = generate_holder_keys()
    return jsonify({"public_key": str(y)})


@app.route("/authenticate", methods=["POST"])
def authenticate():
    r, t = generate_commitment()
    c = generate_challenge()
    s = calculate_response(x, r, c)
    result = bool(verify_proof(y, t, c, s))
    return jsonify({
        "commitment": str(t),
        "challenge": str(c),
        "response": str(s),
        "success": result,
    })


@app.route("/attack", methods=["POST"])
def attack():
    wrong_key = (x % (Q - 1)) + 1
    r, t = generate_commitment()
    c = generate_challenge()
    s = calculate_response(wrong_key, r, c)
    result = bool(verify_proof(y, t, c, s))
    return jsonify({
        "commitment": str(t),
        "challenge": str(c),
        "response": str(s),
        "success": result,
    })


if __name__ == "__main__":
    app.run(port=5000)