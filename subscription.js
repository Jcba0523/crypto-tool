// ==================== Subscription Link Mode ====================
let subscriptionPlaintext = '';
let subscriptionResultVisible = false;

function validateSubscriptionLink(value) {
    const link = value.trim();
    if (!link) throw new Error("请输入订阅链接");
    if (/\s/.test(link)) throw new Error("订阅链接不能包含空格或换行");
    if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(link)) {
        throw new Error("链接需包含有效协议，例如 https://");
    }
    try {
        new URL(link);
    } catch (e) {
        throw new Error("订阅链接格式无效");
    }
    return link;
}

async function subscriptionAESEncrypt(password, plaintext, rounds) {
    const enc = new TextEncoder();
    let currentData = enc.encode(plaintext);
    for (let i = 0; i < rounds; i++) {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const key = await deriveAESKey(`${password}_round_${i}`, salt);
        const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, currentData);
        const result = new Uint8Array(salt.length + iv.length + cipher.byteLength);
        result.set(salt, 0);
        result.set(iv, 16);
        result.set(new Uint8Array(cipher), 28);
        currentData = enc.encode(bytesToHex(result));
    }
    return decodeUTF8(currentData);
}

async function subscriptionAESDecrypt(password, input, rounds) {
    let currentHex = input.trim();
    for (let i = rounds - 1; i >= 0; i--) {
        const data = hexToBytes(currentHex);
        if (data.length < 44) throw new Error("AES 密文格式无效或长度不足");
        const salt = data.slice(0, 16);
        const iv = data.slice(16, 28);
        const cipher = data.slice(28);
        const key = await deriveAESKey(`${password}_round_${i}`, salt);
        const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher);
        currentHex = decodeUTF8(decrypted);
    }
    return currentHex;
}

function showSubscriptionError(id, message) {
    const errorEl = $(id);
    errorEl.innerText = message;
    errorEl.style.display = message ? 'block' : 'none';
}

async function handleSubscriptionEncrypt() {
    const btn = $('subscription-enc-btn');
    btn.disabled = true;
    btn.innerText = '加密中...';
    showSubscriptionError('subscription-enc-error', '');
    $('subscription-enc-res').style.display = 'none';
    $('subscription-enc-output').innerText = '';

    try {
        const link = validateSubscriptionLink($('subscription-link-input').value);
        const password = $('subscription-enc-key').value;
        const confirmation = $('subscription-enc-key-confirm').value;
        if (!password) throw new Error("请输入加密密码");
        if (password !== confirmation) throw new Error("两次输入的密码不一致");
        const rounds = parseRoundCount($('subscription-rounds').value);
        const ciphertext = await subscriptionAESEncrypt(password, link, rounds);
        $('subscription-enc-output').innerText = ciphertext;
        $('subscription-enc-res').style.display = 'block';
        showToast("订阅链接加密成功", "success");
    } catch (e) {
        showSubscriptionError('subscription-enc-error', "加密失败: " + (e.message || "未知错误"));
    } finally {
        btn.disabled = false;
        btn.innerText = '加密链接';
    }
}

function maskSubscriptionLink(link) {
    try {
        const parsed = new URL(link);
        if (!parsed.host) return `${parsed.protocol}//••••••••`;
        const firstSegment = parsed.pathname.split('/').filter(Boolean)[0] || '';
        const pathHint = firstSegment ? `/${firstSegment.slice(0, 3)}...` : '';
        return `${parsed.protocol}//${parsed.host}${pathHint}  [完整链接已隐藏]`;
    } catch (e) {
        return '••••••••';
    }
}

function renderSubscriptionResult() {
    if (!subscriptionPlaintext) return;
    $('subscription-dec-output').innerText = subscriptionResultVisible
        ? subscriptionPlaintext
        : maskSubscriptionLink(subscriptionPlaintext);
    $('subscription-dec-res-title').innerText = subscriptionResultVisible
        ? '解密结果（明文）'
        : '解密结果（已掩码）';
    $('subscription-toggle-result').innerText = subscriptionResultVisible ? '隐藏明文' : '显示明文';
}

async function handleSubscriptionDecrypt() {
    const btn = $('subscription-dec-btn');
    btn.disabled = true;
    btn.innerText = '解密中...';
    showSubscriptionError('subscription-dec-error', '');
    subscriptionPlaintext = '';
    subscriptionResultVisible = false;
    $('subscription-dec-output').innerText = '';
    $('subscription-dec-res').style.display = 'none';

    try {
        const password = $('subscription-dec-key').value;
        const input = $('subscription-dec-input').value;
        if (!password) throw new Error("请输入解密密码");
        if (!input.trim()) throw new Error("请输入 Hex 密文");
        const rounds = parseRoundCount($('subscription-rounds').value);
        const plaintext = await subscriptionAESDecrypt(password, input, rounds);
        subscriptionPlaintext = validateSubscriptionLink(plaintext);
        renderSubscriptionResult();
        $('subscription-dec-res').style.display = 'block';
        showToast("订阅链接解密成功", "success");
    } catch (e) {
        subscriptionPlaintext = '';
        const message = e.name === 'OperationError'
            ? "密码错误、轮数不匹配或数据损坏"
            : (e.message || "未知错误");
        showSubscriptionError('subscription-dec-error', "解密失败: " + message);
    } finally {
        btn.disabled = false;
        btn.innerText = '解密链接';
    }
}

function toggleSubscriptionResult() {
    if (!subscriptionPlaintext) return showToast("请先解密订阅链接", "error");
    subscriptionResultVisible = !subscriptionResultVisible;
    renderSubscriptionResult();
}

async function copySubscriptionPlaintext() {
    if (!subscriptionPlaintext) return showToast("请先解密订阅链接", "error");
    try {
        await navigator.clipboard.writeText(subscriptionPlaintext);
        showToast("完整订阅链接已复制", "success");
    } catch (e) {
        showToast("复制失败: " + e.message, "error");
    }
}

function downloadSubscriptionCipher() {
    const ciphertext = $('subscription-enc-output').innerText;
    if (!ciphertext) return showToast("请先加密订阅链接", "error");
    const blob = new Blob([ciphertext], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'subscription-encrypted.txt';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
    showToast("密文文件已生成", "success");
}

async function importSubscriptionCipher(event) {
    const input = event.target;
    const file = input.files && input.files[0];
    if (!file) return;
    try {
        if (file.size > 2 * 1024 * 1024) throw new Error("密文文件不能超过 2 MB");
        const ciphertext = (await file.text()).trim();
        if (!ciphertext) throw new Error("密文文件为空");
        hexToBytes(ciphertext);
        $('subscription-dec-input').value = ciphertext;
        showSubscriptionError('subscription-dec-error', '');
        showToast("密文文件已导入", "success");
    } catch (e) {
        showSubscriptionError('subscription-dec-error', "导入失败: " + (e.message || "文件无法读取"));
    } finally {
        input.value = '';
    }
}

function bindSubscriptionPasswordToggle(buttonId, inputId, label) {
    $(buttonId).addEventListener('click', () => {
        const input = $(inputId);
        const shouldShow = input.type === 'password';
        input.type = shouldShow ? 'text' : 'password';
        $(buttonId).innerText = shouldShow ? '隐藏' : '显示';
        $(buttonId).setAttribute('aria-label', `${shouldShow ? '隐藏' : '显示'}${label}`);
        $(buttonId).setAttribute('aria-pressed', String(shouldShow));
    });
}

bindSubscriptionPasswordToggle('toggleSubscriptionEncPassword', 'subscription-enc-key', '加密密码');
bindSubscriptionPasswordToggle('toggleSubscriptionDecPassword', 'subscription-dec-key', '解密密码');

function clearSubscriptionMode() {
    [
        'subscription-link-input', 'subscription-enc-key', 'subscription-enc-key-confirm',
        'subscription-dec-input', 'subscription-dec-key'
    ].forEach(id => { $(id).value = ''; });
    $('subscription-rounds').value = '1';
    $('subscription-enc-output').innerText = '';
    $('subscription-dec-output').innerText = '';
    $('subscription-enc-res').style.display = 'none';
    $('subscription-dec-res').style.display = 'none';
    showSubscriptionError('subscription-enc-error', '');
    showSubscriptionError('subscription-dec-error', '');
    subscriptionPlaintext = '';
    subscriptionResultVisible = false;
    renderSubscriptionResult();
    $('subscription-dec-res-title').innerText = '解密结果（已掩码）';
    $('subscription-toggle-result').innerText = '显示明文';
    $('subscription-enc-key').type = 'password';
    $('subscription-dec-key').type = 'password';
    $('toggleSubscriptionEncPassword').innerText = '显示';
    $('toggleSubscriptionDecPassword').innerText = '显示';
    $('toggleSubscriptionEncPassword').setAttribute('aria-pressed', 'false');
    $('toggleSubscriptionDecPassword').setAttribute('aria-pressed', 'false');
    showToast("订阅链接模式已清空", "info");
}
