from flask import Flask, render_template, request, jsonify
import base64, hashlib, os
from urllib.parse import quote, unquote

from Crypto.Cipher import AES, DES, DES3
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Util.Padding import pad, unpad

app = Flask(__name__)

#  HELPERS

def make_key(secret: str, length: int) -> bytes:
    """Derive a key of the required byte length from any string."""
    return hashlib.sha256(secret.encode()).digest()[:length]


# SYMMETRIC ENCRYPTION / DECRYPTION

def aes_encrypt(text: str, secret: str) -> str:
    key    = make_key(secret, 16)           
    cipher = AES.new(key, AES.MODE_CBC)    
    ct     = cipher.encrypt(pad(text.encode(), AES.block_size))
    return base64.b64encode(cipher.iv + ct).decode()

def aes_decrypt(data: str, secret: str) -> str:
    key = make_key(secret, 16)
    raw = base64.b64decode(data)
    iv, ct = raw[:16], raw[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode()


def des_encrypt(text: str, secret: str) -> str:
    key    = make_key(secret, 8)            
    cipher = DES.new(key, DES.MODE_CBC)
    ct     = cipher.encrypt(pad(text.encode(), DES.block_size))
    return base64.b64encode(cipher.iv + ct).decode()

def des_decrypt(data: str, secret: str) -> str:
    key = make_key(secret, 8)
    raw = base64.b64decode(data)
    iv, ct = raw[:8], raw[8:]
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES.block_size).decode()


def des3_encrypt(text: str, secret: str) -> str:
    key    = make_key(secret, 24)           
    cipher = DES3.new(key, DES3.MODE_CBC)
    ct     = cipher.encrypt(pad(text.encode(), DES3.block_size))
    return base64.b64encode(cipher.iv + ct).decode()

def des3_decrypt(data: str, secret: str) -> str:
    key = make_key(secret, 24)
    raw = base64.b64decode(data)
    iv, ct = raw[:8], raw[8:]
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), DES3.block_size).decode()


# RSA ENCRYPTION / DECRYPTION

def rsa_generate_keys():
    key = RSA.generate(1024)              
    return key.export_key().decode(), key.publickey().export_key().decode()

def rsa_encrypt(text: str, public_pem: str) -> str:
    pub    = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(pub)
    return base64.b64encode(cipher.encrypt(text.encode())).decode()

def rsa_decrypt(data: str, private_pem: str) -> str:
    priv   = RSA.import_key(private_pem)
    cipher = PKCS1_OAEP.new(priv)
    return cipher.decrypt(base64.b64decode(data)).decode()


# ENCODING / DECODING

def encode_base64(text): return base64.b64encode(text.encode()).decode()
def decode_base64(text): return base64.b64decode(text).decode()

def encode_hex(text): return text.encode().hex()
def decode_hex(text): return bytes.fromhex(text).decode()

def encode_url(text): return quote(text, safe='')
def decode_url(text): return unquote(text)


# HASHING

def hash_sha256(text): return hashlib.sha256(text.encode()).hexdigest()
def hash_sha512(text): return hashlib.sha512(text.encode()).hexdigest()

def hash_salted(text, salt=None):
    if not salt:
        salt = os.urandom(16).hex()       
    digest = hashlib.sha256((salt + text).encode()).hexdigest()
    return digest, salt


# ROUTES

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/symmetric', methods=['POST'])
def api_symmetric():
    d = request.json
    algo, op, text, key = d.get('algorithm'), d.get('operation'), d.get('text',''), d.get('key','')
    try:
        fn = {'AES': (aes_encrypt, aes_decrypt),
              'DES': (des_encrypt, des_decrypt),
              '3DES': (des3_encrypt, des3_decrypt)}.get(algo)
        if not fn:
            return jsonify({'error': f'Unknown algorithm: {algo}'}), 400
        result = fn[0](text, key) if op == 'encrypt' else fn[1](text, key)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/rsa/generate', methods=['POST'])
def api_rsa_generate():
    try:
        priv, pub = rsa_generate_keys()
        return jsonify({'private_key': priv, 'public_key': pub})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/rsa/encrypt', methods=['POST'])
def api_rsa_encrypt():
    d = request.json
    try:
        return jsonify({'result': rsa_encrypt(d['text'], d['public_key'])})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/rsa/decrypt', methods=['POST'])
def api_rsa_decrypt():
    d = request.json
    try:
        return jsonify({'result': rsa_decrypt(d['text'], d['private_key'])})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/encoding', methods=['POST'])
def api_encoding():
    d = request.json
    tech, op, text = d.get('technique'), d.get('operation'), d.get('text','')
    try:
        fn = {'Base64': (encode_base64, decode_base64),
              'Hex':    (encode_hex,    decode_hex),
              'URL':    (encode_url,    decode_url)}.get(tech)
        if not fn:
            return jsonify({'error': f'Unknown technique: {tech}'}), 400
        result = fn[0](text) if op == 'encode' else fn[1](text)
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/hashing', methods=['POST'])
def api_hashing():
    d = request.json
    algo, text, salt = d.get('algorithm'), d.get('text',''), d.get('salt', None)
    try:
        if algo == 'SHA-256':
            return jsonify({'result': hash_sha256(text)})
        elif algo == 'SHA-512':
            return jsonify({'result': hash_sha512(text)})
        elif algo == 'Salted':
            h, s = hash_salted(text, salt)
            return jsonify({'result': h, 'salt': s})
        else:
            return jsonify({'error': f'Unknown algorithm: {algo}'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 400


if __name__ == '__main__':
    print("Crypto Toolkit running at http://127.0.0.1:5000")
    app.run(debug=True, port=5000)
