// FRONTEND LOGIC

// Segment Group Helper 

function initSegGroups() {
  document.querySelectorAll('.seg-group').forEach(group => {
    group.querySelectorAll('.seg').forEach(btn => {
      btn.addEventListener('click', () => {
        group.querySelectorAll('.seg').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        // Special logic for RSA operation switch
        if (group.id === 'rsa-op-group') toggleRSAInputs(btn.dataset.val);
        // Special logic for hash algo switch
        if (group.id === 'hash-algo-group') toggleSaltField(btn.dataset.val);
      });
    });
  });
}

function getActiveVal(groupId) {
  const group = document.getElementById(groupId);
  const active = group.querySelector('.seg.active');
  return active ? active.dataset.val : null;
}

//  RSA Input Toggle

function toggleRSAInputs(op) {
  document.getElementById('rsa-pub-input-block').style.display = op === 'encrypt' ? '' : 'none';
  document.getElementById('rsa-priv-input-block').style.display = op === 'decrypt' ? '' : 'none';
}

// Salt Field Toggle 

function toggleSaltField(algo) {
  document.getElementById('salt-field').style.display = algo === 'Salted' ? '' : 'none';
}

//  Show / Hide Result 

function showResult(boxId, textId, content, isError) {
  const box = document.getElementById(boxId);
  const text = document.getElementById(textId);
  box.style.display = '';
  text.textContent = content;
  text.className = 'result-text mono' + (isError ? ' error-text' : '');
}

//  API Call Helper 

async function apiPost(endpoint, payload) {
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  return res.json();
}

//  Set Button Loading 

function setLoading(btn, loading) {
  if (loading) {
    btn._origHTML = btn.innerHTML;
    btn.innerHTML = '<span class="spinner"></span> Processing…';
    btn.disabled = true;
  } else {
    btn.innerHTML = btn._origHTML;
    btn.disabled = false;
  }
}


//  1. SYMMETRIC ENCRYPTION 

async function runSymmetric() {
  const algorithm = getActiveVal('sym-algo-group');
  const operation = getActiveVal('sym-op-group');
  const text = document.getElementById('sym-input').value.trim();
  const key  = document.getElementById('sym-key').value.trim();

  if (!text) return alert('Please enter input text.');
  if (!key)  return alert('Please enter a secret key.');

  const btn = event.currentTarget;
  setLoading(btn, true);

  try {
    const data = await apiPost('/api/symmetric', { algorithm, operation, text, key });
    showResult('sym-result', 'sym-result-text', data.error || data.result, !!data.error);
  } catch (e) {
    showResult('sym-result', 'sym-result-text', 'Network error: ' + e.message, true);
  } finally {
    setLoading(btn, false);
  }
}

//  2. RSA ENCRYPTION

async function generateRSAKeys() {
  const btn = document.getElementById('rsa-gen-btn');
  setLoading(btn, true);

  try {
    const data = await apiPost('/api/rsa/generate', {});
    if (data.error) {
      alert('Error: ' + data.error);
      return;
    }
    document.getElementById('rsa-pub').value = data.public_key;
    document.getElementById('rsa-priv').value = data.private_key;
    document.getElementById('rsa-pub-in').value = data.public_key;
    document.getElementById('rsa-priv-in').value = data.private_key;
    document.getElementById('rsa-keys-block').style.display = '';
  } catch (e) {
    alert('Network error: ' + e.message);
  } finally {
    setLoading(btn, false);
  }
}

async function runRSA() {
  const operation = getActiveVal('rsa-op-group');
  const text = document.getElementById('rsa-text').value.trim();

  if (!text) return alert('Please enter input text.');

  const btn = event.currentTarget;
  setLoading(btn, true);

  try {
    let data;
    if (operation === 'encrypt') {
      const public_key = document.getElementById('rsa-pub-in').value.trim();
      if (!public_key) { alert('Please paste or generate a public key.'); setLoading(btn, false); return; }
      data = await apiPost('/api/rsa/encrypt', { text, public_key });
    } else {
      const private_key = document.getElementById('rsa-priv-in').value.trim();
      if (!private_key) { alert('Please paste or generate a private key.'); setLoading(btn, false); return; }
      data = await apiPost('/api/rsa/decrypt', { text, private_key });
    }
    showResult('rsa-result', 'rsa-result-text', data.error || data.result, !!data.error);
  } catch (e) {
    showResult('rsa-result', 'rsa-result-text', 'Network error: ' + e.message, true);
  } finally {
    setLoading(btn, false);
  }
}

//  3. ENCODING / DECODING

async function runEncoding() {
  const technique = getActiveVal('enc-algo-group');
  const operation = getActiveVal('enc-op-group');
  const text = document.getElementById('enc-input').value;

  if (!text) return alert('Please enter input text.');

  const btn = event.currentTarget;
  setLoading(btn, true);

  try {
    const data = await apiPost('/api/encoding', { technique, operation, text });
    showResult('enc-result', 'enc-result-text', data.error || data.result, !!data.error);
  } catch (e) {
    showResult('enc-result', 'enc-result-text', 'Network error: ' + e.message, true);
  } finally {
    setLoading(btn, false);
  }
}

//  4. HASHING

async function runHashing() {
  const algorithm = getActiveVal('hash-algo-group');
  const text = document.getElementById('hash-input').value.trim();
  const salt = document.getElementById('hash-salt').value.trim();

  if (!text) return alert('Please enter input text.');

  const btn = event.currentTarget;
  setLoading(btn, true);

  try {
    const payload = { algorithm, text };
    if (algorithm === 'Salted' && salt) payload.salt = salt;

    const data = await apiPost('/api/hashing', payload);
    if (data.error) {
      showResult('hash-result', 'hash-result-text', data.error, true);
      document.getElementById('hash-salt-display').style.display = 'none';
    } else {
      showResult('hash-result', 'hash-result-text', data.result, false);
      if (data.salt) {
        document.getElementById('hash-salt-display').style.display = '';
        document.getElementById('hash-salt-val').textContent = data.salt;
      } else {
        document.getElementById('hash-salt-display').style.display = 'none';
      }
    }
  } catch (e) {
    showResult('hash-result', 'hash-result-text', 'Network error: ' + e.message, true);
  } finally {
    setLoading(btn, false);
  }
}

//  Copy to Clipboard 

function copyResult(elementId) {
  const el = document.getElementById(elementId);
  const text = el.value !== undefined ? el.value : el.textContent;
  navigator.clipboard.writeText(text).then(() => {
    const toast = document.getElementById('toast');
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2000);
  });
}

//  Init 

document.addEventListener('DOMContentLoaded', () => {
  initSegGroups();
});
