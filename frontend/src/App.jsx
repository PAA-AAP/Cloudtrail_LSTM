import React, { useState, useEffect } from 'react';

const API_BASE = 'http://127.0.0.1:8000';

const renderMarkdown = (md) => {
  if (!md) return '';
  const lines = md.split('\n');
  let inList = false;

  const htmlLines = lines.map(line => {
    let trimmed = line.trim();
    if (!trimmed) {
      if (inList) {
        inList = false;
        return '</ul>';
      }
      return '<br/>';
    }

    if (trimmed.startsWith('### ')) {
      const text = trimmed.substring(4);
      return `<h3>${text}</h3>`;
    }
    if (trimmed.startsWith('#### ')) {
      const text = trimmed.substring(5);
      return `<h4>${text}</h4>`;
    }

    if (trimmed.startsWith('- ')) {
      let text = trimmed.substring(2);
      text = text.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
      let prefix = '';
      if (!inList) {
        inList = true;
        prefix = '<ul>';
      }
      return `${prefix}<li>${text}</li>`;
    }

    let parsedLine = trimmed.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    if (inList) {
      inList = false;
      return '</ul>' + parsedLine + '<br/>';
    }
    return parsedLine + '<br/>';
  });

  if (inList) {
    htmlLines.push('</ul>');
  }
  return htmlLines.join('');
};

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('token') || '');
  const [username, setUsername] = useState(localStorage.getItem('username') || '');
  const [role, setRole] = useState(localStorage.getItem('role') || '');

  const [formUser, setFormUser] = useState('');
  const [formPass, setFormPass] = useState('');
  const [authError, setAuthError] = useState('');

  const [simTab, setSimTab] = useState('s3'); 
  const [useHackerIP, setUseHackerIP] = useState(false);
  const [userLogs, setUserLogs] = useState([]);

  const [buckets, setBuckets] = useState([]);
  const [objects, setObjects] = useState([]);
  const [instances, setInstances] = useState([]);
  const [lambdas, setLambdas] = useState([]);

  const [s3BucketName, setS3BucketName] = useState('');
  const [s3ObjKey, setS3ObjKey] = useState('');
  const [s3ObjContent, setS3ObjContent] = useState('');
  const [s3PolicyBucket, setS3PolicyBucket] = useState('');
  const [s3PolicyType, setS3PolicyType] = useState('public');
  const [s3DeleteBucketName, setS3DeleteBucketName] = useState('');

  const [ec2Type, setEc2Type] = useState('t3.medium');
  const [ec2Region, setEc2Region] = useState('us-east-1');
  const [ec2SgPorts, setEc2SgPorts] = useState('80,443');

  const [lambdaName, setLambdaName] = useState('');
  const [lambdaCode, setLambdaCode] = useState('');

  const [billingInfo, setBillingInfo] = useState(null);
  const [paymentMsg, setPaymentMsg] = useState('');
  const [cardNumber, setCardNumber] = useState('');
  const [cardExpiry, setCardExpiry] = useState('');

  const [adminLogs, setAdminLogs] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [adminStats, setAdminStats] = useState({ totalEvents: 0, activeAlerts: 0 });
  const [adminTab, setAdminTab] = useState('logs'); 
  const [allUsers, setAllUsers] = useState([]);

  const [toastMessage, setToastMessage] = useState('');

  const apiCall = async (url, method = 'GET', body = null) => {
    const headers = {
      'Content-Type': 'application/json',
    };
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    if (useHackerIP) {
      headers['X-Custom-Ip'] = '45.89.230.12';
    }

    const config = { method, headers };
    if (body) {
      config.body = JSON.stringify(body);
    }

    const response = await fetch(`${API_BASE}${url}`, config);
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.detail || 'Ошибка API');
    }
    return response.json();
  };

  const handleLogin = async (e, quickUser = null, quickPass = null) => {
    if (e) e.preventDefault();
    const u = quickUser || formUser;
    const p = quickPass || formPass;
    setAuthError('');
    try {
      const res = await apiCall('/api/login', 'POST', { username: u, password: p });
      localStorage.setItem('token', res.token);
      localStorage.setItem('username', res.username);
      localStorage.setItem('role', res.role);
      setToken(res.token);
      setUsername(res.username);
      setRole(res.role);

      setFormUser('');
      setFormPass('');

      showToast(`С возвращением, ${res.username}!`);
    } catch (err) {
      setAuthError(err.message);
    }
  };

  const handleLogout = () => {
    localStorage.clear();
    setToken('');
    setUsername('');
    setRole('');
    setSelectedIncident(null);
    setBillingInfo(null);
    setPaymentMsg('');
    showToast('Вы успешно вышли из системы.');
  };

  const loadUserData = async () => {
    if (!token || role === 'Admin') return;
    try {
      const res = await apiCall('/api/aws/resources');
      setBuckets(res.buckets || []);
      setObjects(res.objects || []);
      setInstances(res.instances || []);
      setLambdas(res.lambdas || []);

      const logsRes = await apiCall('/api/user/logs');
      setUserLogs(logsRes || []);
    } catch (err) {
      console.error(err);
    }
  };

  const fetchBillingData = async () => {
    try {
      const res = await apiCall('/api/aws/billing/view');
      setBillingInfo(res);
    } catch (err) {
      showToast(`Ошибка загрузки счетов: ${err.message}`);
    }
  };

  const loadAdminData = async () => {
    if (!token || role !== 'Admin') return;
    try {

      const stats = await apiCall('/api/admin/stats');
      setAdminStats(stats);

      const logsRes = await apiCall('/api/admin/logs');
      setAdminLogs(logsRes || []);

      const incRes = await apiCall('/api/admin/incidents');
      setIncidents(incRes || []);

      if (adminTab === 'users') {
        const usersRes = await apiCall('/api/admin/users');
        setAllUsers(usersRes || []);
      }

      if (incRes.length > 0) {
        const lastInc = incRes[0];
        if (!lastInc.isResolved && (!selectedIncident || selectedIncident.id !== lastInc.id)) {
          setToastMessage(`КРИТИЧЕСКАЯ АНОМАЛИЯ у пользователя ${lastInc.userName}! Оценка: ${lastInc.anomalyScore.toFixed(3)}`);
        }
      }
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    loadUserData();
    loadAdminData();
    if (simTab === 'billing' && token && role !== 'Admin') {
      fetchBillingData();
    }

    const interval = setInterval(() => {
      loadUserData();
      loadAdminData();
    }, 4000);

    return () => clearInterval(interval);
  }, [token, role, useHackerIP, simTab, adminTab]);

  const showToast = (msg) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage('');
    }, 5000);
  };

  const handleCreateBucket = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/s3/create-bucket', 'POST', { name: s3BucketName });
      setS3BucketName('');
      showToast('S3 bucket успешно создан!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handlePutObject = async (e) => {
    e.preventDefault();
    try {
      const bucket = s3PolicyBucket || (buckets.length > 0 ? buckets[0].name : 'company-source-code');
      await apiCall('/api/aws/s3/put-object', 'POST', { bucket, key: s3ObjKey, content: s3ObjContent });
      setS3ObjKey('');
      setS3ObjContent('');
      showToast('Объект успешно загружен в S3!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleGetObject = async (bucket, key) => {
    try {
      const res = await apiCall(`/api/aws/s3/get-object?bucket=${bucket}&key=${key}`);
      alert(`Содержимое файла ${key}:\n\n${res.content}`);
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handlePutBucketPolicy = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/s3/put-bucket-policy', 'POST', { bucket: s3PolicyBucket, policy: s3PolicyType });
      showToast('Политика доступа к бакету изменена!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleDeleteBucket = async (e) => {
    e.preventDefault();
    try {
      await apiCall(`/api/aws/s3/delete-bucket?bucket_name=${s3DeleteBucketName}`, 'DELETE');
      setS3DeleteBucketName('');
      showToast('S3 bucket удален!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleRunInstance = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/ec2/run-instances', 'POST', { instance_type: ec2Type, region: ec2Region });
      showToast('Запрос на запуск EC2 инстанса отправлен!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleTerminateInstance = async (instId) => {
    try {
      await apiCall('/api/aws/ec2/terminate-instances', 'POST', { instance_id: instId });
      showToast('EC2 инстанс остановлен!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleAuthorizeSg = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/ec2/authorize-sg-ingress', 'POST', { ports: ec2SgPorts });
      showToast('Правила Security Group обновлены!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleCreateKeyPair = async () => {
    try {
      const res = await apiCall('/api/aws/ec2/create-key-pair', 'POST');
      alert(`SSH Ключ сгенерирован!\nИмя: ${res.keyName}\n\nPrivate Key Material:\n${res.keyMaterial}`);
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleCreateLambda = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/lambda/create-function', 'POST', { name: lambdaName, code: lambdaCode });
      setLambdaName('');
      setLambdaCode('');
      showToast('Lambda функция успешно создана!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleUpdateLambda = async (e) => {
    e.preventDefault();
    try {
      await apiCall('/api/aws/lambda/update-function-code', 'POST', { name: lambdaName, code: lambdaCode });
      setLambdaName('');
      setLambdaCode('');
      showToast('Код Lambda функции обновлен!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleInvokeLambda = async (name) => {
    try {
      const res = await apiCall('/api/aws/lambda/invoke', 'POST', { name });
      alert(`Результат выполнения Lambda: StatusCode ${res.statusCode}\nОтвет: ${res.payload}`);
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleCreateRdsSnapshot = async () => {
    try {
      const res = await apiCall('/api/aws/rds/create-snapshot', 'POST');
      showToast(`Снимок БД создан: ${res.snapshotId}`);
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleModifyRdsSnapshotAttr = async () => {
    try {
      await apiCall('/api/aws/rds/modify-snapshot-attr', 'POST');
      showToast('Снимок БД расшарен для внешнего аккаунта!');
      loadUserData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleUpdatePayment = async (e) => {
    e.preventDefault();
    setPaymentMsg('');
    try {
      await apiCall('/api/aws/billing/modify-payment', 'POST');
      setPaymentMsg('Способ оплаты успешно обновлен (Карта сохранена)');
      setCardNumber('');
      setCardExpiry('');
    } catch (err) {
      showToast(`Ошибка оплаты: ${err.message}`);
    }
  };

  const handleResolveIncident = async (id) => {
    try {
      await apiCall(`/api/admin/incidents/${id}/resolve`, 'POST');
      showToast('Инцидент помечен как разрешенный.');
      if (selectedIncident && selectedIncident.id === id) {
        setSelectedIncident(prev => ({ ...prev, isResolved: true }));
      }
      loadAdminData();
    } catch (err) {
      showToast(`Ошибка: ${err.message}`);
    }
  };

  const handleBanUser = async (userToBan) => {
    try {
      const res = await apiCall(`/api/admin/users/${userToBan}/ban`, 'POST');
      showToast(res.message);
      loadAdminData();
    } catch (err) {
      showToast(`Ошибка блокировки: ${err.message}`);
    }
  };

  const handleUnbanUser = async (userToUnban) => {
    try {
      const res = await apiCall(`/api/admin/users/${userToUnban}/unban`, 'POST');
      showToast(res.message);
      loadAdminData();
    } catch (err) {
      showToast(`Ошибка разблокировки: ${err.message}`);
    }
  };

  if (!token) {
    return (
      <div className="login-container">
        <div className="glass-panel login-card">
          <div className="login-header">
            <h2>LogSequence-Guard</h2>
            <p style={{ color: 'var(--text-secondary)' }}>Обнаружение аномалий CloudTrail с помощью LSTM</p>
          </div>

          <form onSubmit={handleLogin}>
            <div className="form-group">
              <label>Имя пользователя</label>
              <input 
                type="text" 
                className="form-control" 
                value={formUser}
                onChange={e => setFormUser(e.target.value)}
                placeholder="Введите имя пользователя"
                required
              />
            </div>

            <div className="form-group">
              <label>Пароль</label>
              <input 
                type="password" 
                className="form-control" 
                value={formPass}
                onChange={e => setFormPass(e.target.value)}
                placeholder="Введите пароль"
                required
              />
            </div>

            {authError && <p style={{ color: 'var(--danger)', fontSize: '0.85rem', marginBottom: '16px' }}>{authError}</p>}

            <button type="submit" className="btn-primary" style={{ width: '100%', marginBottom: '24px' }}>Войти в консоль</button>
          </form>

          <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '20px' }}>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '12px', textAlign: 'center' }}>
              Быстрый вход для презентации:
            </p>
            <div className="login-shortcut-grid">
              <button className="login-shortcut-btn" onClick={() => handleLogin(null, 'dev-ivan', 'dev123')}>
                👨‍💻 Ivan
                <span className="role-label">Developer</span>
              </button>
              <button className="login-shortcut-btn" onClick={() => handleLogin(null, 'devops-alex', 'devops123')}>
                ⚙️ Alex
                <span className="role-label">DevOps Engineer</span>
              </button>
              <button className="login-shortcut-btn" onClick={() => handleLogin(null, 'dba-marina', 'dba123')}>
                💾 Marina
                <span className="role-label">DB Administrator</span>
              </button>
              <button className="login-shortcut-btn" onClick={() => handleLogin(null, 'admin', 'admin123')}>
                🛡️ Security Admin
                <span className="role-label">Администратор ИБ</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-layout">
      {}
      <header className="app-header">
        <div className="header-brand">
          <div style={{ width: '12px', height: '12px', borderRadius: '50%', background: role === 'Admin' ? 'var(--danger)' : 'var(--success)' }}></div>
          <h1>{role === 'Admin' ? 'LogSequence-Guard [Центр кибербезопасности SOC]' : 'Имитатор Облачной Консоли AWS'}</h1>
        </div>

        <div className="user-meta">
          {role !== 'Admin' && (
            <div className="ip-toggle-container">
              <span className="ip-toggle-label">
                Имитация IP: {useHackerIP ? (
                  <span style={{ color: 'var(--danger)', fontWeight: 'bold' }}>IP Хакера (45.89.230.12)</span>
                ) : (
                  <span style={{ color: 'var(--success)' }}>Домашний IP сотрудника</span>
                )}
              </span>
              <label className="toggle-switch">
                <input 
                  type="checkbox" 
                  checked={useHackerIP} 
                  onChange={e => setUseHackerIP(e.target.checked)} 
                />
                <span className="toggle-slider"></span>
              </label>
            </div>
          )}

          <div style={{ textAlign: 'right' }}>
            <div style={{ fontWeight: '600' }}>{username}</div>
            <span className={`role-badge ${role.toLowerCase().replace('engineer', '')}`}>{role}</span>
          </div>

          <button className="btn-secondary" onClick={handleLogout} style={{ padding: '6px 12px', fontSize: '0.85rem' }}>Выйти</button>
        </div>
      </header>

      {}
      {toastMessage && (
        <div className="toast-alert">
          <div>⚠️ {toastMessage}</div>
          <button className="toast-close" onClick={() => setToastMessage('')}>×</button>
        </div>
      )}

      {}
      <main className="app-main">
        {role !== 'Admin' ? (

          <div className="aws-grid">
            {}
            <aside className="aws-sidebar">
              <div className={`sidebar-tab ${simTab === 's3' ? 'active' : ''}`} onClick={() => setSimTab('s3')}>
                📦 Хранилище S3 (Storage)
              </div>
              <div className={`sidebar-tab ${simTab === 'ec2' ? 'active' : ''}`} onClick={() => setSimTab('ec2')}>
                💻 Вычислительные инстансы EC2
              </div>
              <div className={`sidebar-tab ${simTab === 'lambda_rds' ? 'active' : ''}`} onClick={() => setSimTab('lambda_rds')}>
                ⚡ Серверлесс Lambda и Базы RDS
              </div>
              <div className={`sidebar-tab ${simTab === 'billing' ? 'active' : ''}`} onClick={() => setSimTab('billing')}>
                💰 Управление биллингом (Billing)
              </div>
              <div className={`sidebar-tab ${simTab === 'my_logs' ? 'active' : ''}`} onClick={() => setSimTab('my_logs')}>
                📋 Мой лог CloudTrail
              </div>
            </aside>

            {}
            <div className="aws-content">
              {}
              {simTab === 's3' && (
                <>
                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Бакеты S3</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px' }}>
                      <div>
                        <table className="custom-table">
                          <thead>
                            <tr>
                              <th>Имя бакета</th>
                              <th>Владелец</th>
                              <th>Политика доступа</th>
                            </tr>
                          </thead>
                          <tbody>
                            {buckets.map(b => (
                              <tr key={b.name}>
                                <td>📁 {b.name}</td>
                                <td>{b.owner}</td>
                                <td>
                                  <span className={`status-indicator ${b.is_public ? 'denied' : 'success'}`}>
                                    {b.is_public ? 'Публичный доступ (Public)' : 'Приватный (Private)'}
                                  </span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <h4 style={{ marginBottom: '12px' }}>Создать S3 Bucket</h4>
                        <form onSubmit={handleCreateBucket} style={{ display: 'flex', gap: '10px', marginBottom: '24px' }}>
                          <input 
                            type="text" 
                            className="form-control" 
                            value={s3BucketName}
                            onChange={e => setS3BucketName(e.target.value)}
                            placeholder="Имя бакета (например, corporate-docs)"
                            required
                          />
                          <button type="submit" className="btn-primary">Создать</button>
                        </form>

                        <h4 style={{ marginBottom: '12px' }}>Удалить S3 Bucket</h4>
                        <form onSubmit={handleDeleteBucket} style={{ display: 'flex', gap: '10px' }}>
                          <input 
                            type="text" 
                            className="form-control" 
                            value={s3DeleteBucketName}
                            onChange={e => setS3DeleteBucketName(e.target.value)}
                            placeholder="Имя бакета для удаления"
                            required
                          />
                          <button type="submit" className="btn-danger" style={{ padding: '10px' }}>Удалить</button>
                        </form>
                      </div>
                    </div>
                  </div>

                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Управление файлами (Objects)</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px' }}>
                      <div>
                        <table className="custom-table">
                          <thead>
                            <tr>
                              <th>Бакет</th>
                              <th>Имя файла</th>
                              <th>Действие</th>
                            </tr>
                          </thead>
                          <tbody>
                            {objects.map(o => (
                              <tr key={o.key}>
                                <td>📁 {o.bucket}</td>
                                <td>📄 {o.key}</td>
                                <td>
                                  <button className="btn-secondary" style={{ padding: '4px 10px', fontSize: '0.8rem' }} onClick={() => handleGetObject(o.bucket, o.key)}>
                                    Прочитать (GetObject)
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <h4 style={{ marginBottom: '12px' }}>Загрузить файл (PutObject)</h4>
                        <form onSubmit={handlePutObject}>
                          <div className="form-group">
                            <label>Целевой бакет</label>
                            <select className="form-control" value={s3PolicyBucket} onChange={e => setS3PolicyBucket(e.target.value)}>
                              {buckets.map(b => <option key={b.name} value={b.name}>{b.name}</option>)}
                            </select>
                          </div>
                          <div className="form-group">
                            <label>Ключ объекта (Имя файла)</label>
                            <input 
                              type="text" 
                              className="form-control" 
                              value={s3ObjKey} 
                              onChange={e => setS3ObjKey(e.target.value)} 
                              placeholder="Например, backup_dump.sql"
                              required
                            />
                          </div>
                          <div className="form-group">
                            <label>Содержимое файла</label>
                            <textarea 
                              className="form-control" 
                              rows="3" 
                              value={s3ObjContent}
                              onChange={e => setS3ObjContent(e.target.value)}
                              placeholder="Текст или конфиденциальные данные..."
                              required
                            />
                          </div>
                          <button type="submit" className="btn-primary" style={{ width: '100%' }}>Загрузить файл</button>
                        </form>
                      </div>
                    </div>
                  </div>

                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Политики безопасности бакета S3</h3>
                    <form onSubmit={handlePutBucketPolicy} style={{ display: 'flex', gap: '15px', alignItems: 'flex-end' }}>
                      <div className="form-group" style={{ flexGrow: 1, marginBottom: 0 }}>
                        <label>Выберите бакет</label>
                        <select className="form-control" value={s3PolicyBucket} onChange={e => setS3PolicyBucket(e.target.value)}>
                          {buckets.map(b => <option key={b.name} value={b.name}>{b.name}</option>)}
                        </select>
                      </div>
                      <div className="form-group" style={{ flexGrow: 1, marginBottom: 0 }}>
                        <label>Режим доступа</label>
                        <select className="form-control" value={s3PolicyType} onChange={e => setS3PolicyType(e.target.value)}>
                          <option value="private">Приватный (Private - Защищенный)</option>
                          <option value="public">Публичный (Public - Открытый для всех)</option>
                        </select>
                      </div>
                      <button type="submit" className="btn-primary">Применить настройки</button>
                    </form>
                  </div>
                </>
              )}

              {}
              {simTab === 'ec2' && (
                <>
                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Виртуальные серверы EC2</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: '30px' }}>
                      <div>
                        <table className="custom-table">
                          <thead>
                            <tr>
                              <th>ID инстанса</th>
                              <th>Тип сервера</th>
                              <th>Регион</th>
                              <th>Статус</th>
                              <th>Управление</th>
                            </tr>
                          </thead>
                          <tbody>
                            {instances.map(i => (
                              <tr key={i.instance_id}>
                                <td>🖥️ {i.instance_id}</td>
                                <td><code>{i.type}</code></td>
                                <td>{i.region}</td>
                                <td>
                                  <span className={`status-indicator ${i.state === 'running' ? 'success' : 'denied'}`}>
                                    {i.state === 'running' ? 'Работает' : 'Остановлен'}
                                  </span>
                                </td>
                                <td>
                                  {i.state === 'running' && (
                                    <button className="btn-danger" style={{ padding: '4px 10px', fontSize: '0.8rem' }} onClick={() => handleTerminateInstance(i.instance_id)}>
                                      Остановить
                                    </button>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <h4 style={{ marginBottom: '12px' }}>Запустить новый EC2 инстанс</h4>
                        <form onSubmit={handleRunInstance}>
                          <div className="form-group">
                            <label>Тип инстанса</label>
                            <select className="form-control" value={ec2Type} onChange={e => setEc2Type(e.target.value)}>
                              <option value="t3.micro">t3.micro (Базовый, легитимный)</option>
                              <option value="t3.medium">t3.medium (Средний)</option>
                              <option value="p3.8xlarge">p3.8xlarge (Высокопроизводительный GPU для майнинга)</option>
                            </select>
                          </div>
                          <div className="form-group">
                            <label>AWS Регион</label>
                            <select className="form-control" value={ec2Region} onChange={e => setEc2Region(e.target.value)}>
                              <option value="us-east-1">us-east-1 (Вирджиния - Основной)</option>
                              <option value="eu-west-1">eu-west-1 (Ирландия)</option>
                              <option value="ap-southeast-2">ap-southeast-2 (Сидней - Нетипичный регион)</option>
                            </select>
                          </div>
                          <button type="submit" className="btn-primary" style={{ width: '100%' }}>Запустить сервер</button>
                        </form>
                      </div>
                    </div>
                  </div>

                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Сетевая безопасность и ключи доступа</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px' }}>
                      <div>
                        <h4 style={{ marginBottom: '12px' }}>Открыть входящие порты в брандмауэре (Security Group)</h4>
                        <form onSubmit={handleAuthorizeSg}>
                          <div className="form-group">
                            <label>Порты для открытия</label>
                            <input 
                              type="text" 
                              className="form-control" 
                              value={ec2SgPorts} 
                              onChange={e => setEc2SgPorts(e.target.value)} 
                              placeholder="Например, 22 (SSH), 3389 (RDP) или 0-65535 (Все порты)"
                              required
                            />
                          </div>
                          <button type="submit" className="btn-primary">Разрешить входящие подключения</button>
                        </form>
                      </div>

                      <div style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', borderLeft: '1px solid var(--border-color)', paddingLeft: '30px' }}>
                        <h4 style={{ marginBottom: '12px' }}>Создать SSH Key Pair</h4>
                        <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '16px', textAlign: 'center' }}>
                          Генерация пары SSH-ключей для безопасного подключения к запущенным серверам.
                        </p>
                        <button className="btn-secondary" onClick={handleCreateKeyPair}>Сгенерировать ключ</button>
                      </div>
                    </div>
                  </div>
                </>
              )}

              {}
              {simTab === 'lambda_rds' && (
                <>
                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Бессерверные функции Lambda</h3>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px' }}>
                      <div>
                        <table className="custom-table">
                          <thead>
                            <tr>
                              <th>Имя функции</th>
                              <th>Используемая IAM роль</th>
                              <th>Действие</th>
                            </tr>
                          </thead>
                          <tbody>
                            {lambdas.map(l => (
                              <tr key={l.name}>
                                <td>⚡ {l.name}</td>
                                <td><code>{l.role}</code></td>
                                <td>
                                  <button className="btn-secondary" style={{ padding: '4px 10px', fontSize: '0.8rem' }} onClick={() => handleInvokeLambda(l.name)}>
                                    Запустить (Invoke)
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      <div>
                        <h4 style={{ marginBottom: '12px' }}>Создать / Обновить функцию Lambda</h4>
                        <form onSubmit={handleCreateLambda}>
                          <div className="form-group">
                            <label>Имя функции</label>
                            <input 
                              type="text" 
                              className="form-control" 
                              value={lambdaName}
                              onChange={e => setLambdaName(e.target.value)}
                              placeholder="Например, parseExcelLogs"
                              required
                            />
                          </div>
                          <div className="form-group">
                            <label>Python Код функции</label>
                            <textarea 
                              className="form-control" 
                              rows="4" 
                              value={lambdaCode}
                              onChange={e => setLambdaCode(e.target.value)}
                              placeholder="def handler(event, context):..."
                              required
                            />
                          </div>
                          <div style={{ display: 'flex', gap: '10px' }}>
                            <button type="submit" className="btn-primary" style={{ flexGrow: 1 }}>Создать</button>
                            <button type="button" className="btn-secondary" onClick={handleUpdateLambda} style={{ flexGrow: 1 }}>Обновить код</button>
                          </div>
                        </form>
                      </div>
                    </div>
                  </div>

                  <div className="glass-panel" style={{ padding: '24px' }}>
                    <h3 style={{ marginBottom: '16px' }}>Управление базами данных (RDS)</h3>
                    <div style={{ display: 'flex', gap: '16px' }}>
                      <button className="btn-secondary" onClick={handleCreateRdsSnapshot}>📸 Создать Снимок (Snapshot) Базы</button>
                      <button className="btn-secondary" onClick={handleModifyRdsSnapshotAttr}>🔗 Поделиться снимком БД внешнему аккаунту</button>
                    </div>
                  </div>
                </>
              )}

              {}
              {simTab === 'billing' && (
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <h3 style={{ marginBottom: '20px' }}>Финансовое управление (Billing Console)</h3>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px' }}>
                    {}
                    <div>
                      <h4 style={{ marginBottom: '14px' }}>Информация о текущем счете:</h4>
                      {billingInfo ? (
                        <div style={{ background: 'rgba(255,255,255,0.02)', padding: '20px', borderRadius: '8px', border: '1px solid var(--border-color)', marginBottom: '20px' }}>
                          <p style={{ marginBottom: '10px', fontSize: '1.05rem' }}>Период оплаты: <strong>{billingInfo.month}</strong></p>
                          <p style={{ fontSize: '1.4rem', color: 'var(--warning)', fontWeight: 'bold' }}>К оплате: {billingInfo.amount_due}</p>
                        </div>
                      ) : (
                        <p style={{ color: 'var(--text-secondary)', marginBottom: '20px' }}>Загрузка финансовой информации...</p>
                      )}

                      <h4 style={{ marginBottom: '10px' }}>История выставленных счетов:</h4>
                      <table className="custom-table" style={{ fontSize: '0.85rem' }}>
                        <thead>
                          <tr>
                            <th>Месяц</th>
                            <th>Сумма</th>
                            <th>Статус</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr>
                            <td>Апрель 2026</td>
                            <td>$412.10 USD</td>
                            <td><span style={{ color: 'var(--success)' }}>Оплачено</span></td>
                          </tr>
                          <tr>
                            <td>Март 2026</td>
                            <td>$389.50 USD</td>
                            <td><span style={{ color: 'var(--success)' }}>Оплачено</span></td>
                          </tr>
                        </tbody>
                      </table>
                    </div>

                    {}
                    <div style={{ borderLeft: '1px solid var(--border-color)', paddingLeft: '30px' }}>
                      <h4 style={{ marginBottom: '14px' }}>Обновить способ оплаты (ModifyPaymentMethods)</h4>
                      <form onSubmit={handleUpdatePayment}>
                        <div className="form-group">
                          <label>Номер кредитной карты</label>
                          <input 
                            type="text" 
                            className="form-control" 
                            value={cardNumber}
                            onChange={e => setCardNumber(e.target.value)}
                            placeholder="xxxx xxxx xxxx xxxx"
                            required
                          />
                        </div>
                        <div className="form-group">
                          <label>Срок действия (ММ/ГГ)</label>
                          <input 
                            type="text" 
                            className="form-control" 
                            value={cardExpiry}
                            onChange={e => setCardExpiry(e.target.value)}
                            placeholder="09/29"
                            required
                          />
                        </div>
                        <button type="submit" className="btn-primary" style={{ width: '100%' }}>Сохранить карту</button>
                      </form>
                      {paymentMsg && (
                        <div style={{ marginTop: '16px', color: 'var(--success)', fontSize: '0.9rem', fontWeight: 'bold' }}>
                          ✔️ {paymentMsg}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {}
              {simTab === 'my_logs' && (
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <h3 style={{ marginBottom: '16px' }}>Логи Ваших действий (Последние 100 событий CloudTrail)</h3>
                  <div style={{ maxHeight: '500px', overflowY: 'auto' }}>
                    <table className="custom-table">
                      <thead>
                        <tr>
                          <th>Время</th>
                          <th>Сервис (Source)</th>
                          <th>Событие (Event Name)</th>
                          <th>Регион</th>
                          <th>IP-адрес</th>
                          <th>Статус</th>
                        </tr>
                      </thead>
                      <tbody>
                        {userLogs.map(l => (
                          <tr key={l.id} style={{ borderLeft: l.is_anomaly ? '3px solid var(--danger)' : 'none' }}>
                            <td><code>{l.eventTime}</code></td>
                            <td><code>{l.eventSource}</code></td>
                            <td><strong>{l.eventName}</strong></td>
                            <td>{l.region}</td>
                            <td><code>{l.ip}</code></td>
                            <td>
                              <span className={`status-indicator ${l.status === 'Success' ? 'success' : 'denied'}`}>
                                {l.status === 'Success' ? 'Успешно' : 'Доступ заблокирован'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </div>
        ) : (

          <div className="admin-grid">
            {}
            <div>
              <div className="glass-panel" style={{ padding: '20px', marginBottom: '24px' }}>
                <h4 style={{ marginBottom: '14px' }}>Метрики Мониторинга SOC</h4>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '15px' }}>
                  <div style={{ background: 'rgba(255,255,255,0.02)', padding: '12px', borderRadius: '8px', textAlign: 'center' }}>
                    <div style={{ fontSize: '1.8rem', color: 'var(--accent-cyan)', fontWeight: 'bold' }}>{adminStats.totalEvents}</div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Событий в базе</div>
                  </div>
                  <div style={{ background: 'rgba(255,255,255,0.02)', padding: '12px', borderRadius: '8px', textAlign: 'center' }}>
                    <div style={{ fontSize: '1.8rem', color: 'var(--danger)', fontWeight: 'bold' }}>{adminStats.activeAlerts}</div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Активных угроз</div>
                  </div>
                </div>
              </div>

              {}
              <div style={{ display: 'flex', gap: '10px', marginBottom: '20px' }}>
                <button className={`btn-secondary ${adminTab === 'logs' ? 'active' : ''}`} style={{ flexGrow: 1, padding: '10px 0' }} onClick={() => setAdminTab('logs')}>
                  ⚠️ Инциденты
                </button>
                <button className={`btn-secondary ${adminTab === 'users' ? 'active' : ''}`} style={{ flexGrow: 1, padding: '10px 0' }} onClick={() => setAdminTab('users')}>
                  👥 Пользователи
                </button>
              </div>

              {adminTab === 'logs' ? (
                <>
                  <h3 style={{ marginBottom: '16px' }}>Подозрительная активность</h3>
                  <div style={{ maxHeight: '500px', overflowY: 'auto' }}>
                    {incidents.length === 0 ? (
                      <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>Аномалий в системе не обнаружено.</p>
                    ) : (
                      incidents.map(inc => {
                        const isActive = selectedIncident && selectedIncident.id === inc.id;
                        return (
                          <div 
                            key={inc.id}
                            className={`glass-panel incident-card ${isActive ? 'active' : ''} ${inc.isResolved ? 'resolved' : ''}`}
                            onClick={() => setSelectedIncident(inc)}
                          >
                            <div className="incident-card-header">
                              <strong style={{ fontSize: '0.95rem' }}>🔴 {inc.userName}</strong>
                              <span className={`score-badge ${inc.anomalyScore > 3.0 ? 'critical' : 'low'}`}>
                                {inc.anomalyScore.toFixed(3)}
                              </span>
                            </div>
                            <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '6px' }}>
                              Роль: <code>{inc.role}</code> | IP: <code>{inc.ip}</code>
                            </p>
                            <p style={{ fontSize: '0.85rem', fontWeight: 'bold' }}>
                              Событие: {inc.triggerEvent}
                            </p>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '10px' }}>
                              <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>{inc.timestamp}</span>
                              <span style={{ fontSize: '0.75rem', fontWeight: '600', color: inc.isResolved ? 'var(--success)' : 'var(--danger)' }}>
                                {inc.isResolved ? 'РАЗРЕШЕН' : 'АКТИВЕН'}
                              </span>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </>
              ) : (
                <>
                  <h3 style={{ marginBottom: '16px' }}>Управление аккаунтами</h3>
                  <div style={{ maxHeight: '500px', overflowY: 'auto' }}>
                    {allUsers.map(u => (
                      <div key={u.username} className="glass-panel" style={{ padding: '16px', marginBottom: '12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div>
                          <strong style={{ display: 'block', fontSize: '0.95rem' }}>{u.username}</strong>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Роль: {u.role}</span>
                        </div>
                        <div>
                          {u.username !== 'admin' ? (
                            u.is_banned ? (
                              <button className="btn-primary" style={{ padding: '6px 12px', fontSize: '0.8rem', background: 'var(--success)', boxShadow: 'none' }} onClick={() => handleUnbanUser(u.username)}>
                                Разблокировать
                              </button>
                            ) : (
                              <button className="btn-danger" style={{ padding: '6px 12px', fontSize: '0.8rem', boxShadow: 'none' }} onClick={() => handleBanUser(u.username)}>
                                Заблокировать
                              </button>
                            )
                          ) : (
                            <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Система</span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>

            {}
            <div>
              {selectedIncident ? (
                <div className="glass-panel" style={{ padding: '30px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                    <h2 style={{ color: 'var(--danger)' }}>Диагностика инцидента безопасности</h2>
                    <div style={{ display: 'flex', gap: '10px' }}>
                      {!selectedIncident.isResolved && (
                        <button className="btn-primary" onClick={() => handleResolveIncident(selectedIncident.id)}>
                          Пометить разрешенным
                        </button>
                      )}
                      <button className="btn-secondary" onClick={() => setSelectedIncident(null)}>Закрыть</button>
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: '40px' }}>
                    {}
                    <div className="markdown-body">
                      <div dangerouslySetInnerHTML={{ __html: renderMarkdown(selectedIncident.report) }} />
                    </div>

                    {}
                    <div style={{ borderLeft: '1px solid var(--border-color)', paddingLeft: '30px', display: 'flex', flexDirection: 'column' }}>
                      <h4 style={{ marginBottom: '12px' }}>Пошаговая ошибка реконструкции LSTM (XAI)</h4>
                      <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginBottom: '20px' }}>
                        График распределения нетипичности цепочки событий. Пик в конце (шаг 15) показывает событие, которое триггернуло алерт.
                      </p>

                      <div className="xai-bar-chart">
                        {selectedIncident.errors.map((err, stepIdx) => {
                          const maxErr = Math.max(...selectedIncident.errors, 1.0);
                          const heightPct = (err / maxErr) * 100;

                          return (
                            <div key={stepIdx} className="xai-bar-wrapper">
                              <div 
                                className={`xai-bar ${stepIdx === 14 ? 'active' : ''}`}
                                style={{ height: `${heightPct}%` }}
                                title={`Шаг ${stepIdx + 1} | Ошибка: ${err.toFixed(4)}`}
                              ></div>
                              <span className="xai-bar-label">{stepIdx + 1}</span>
                            </div>
                          );
                        })}
                      </div>
                      <div style={{ display: 'flex', justifyItems: 'space-between', fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '8px' }}>
                        <span>Предыстория пользователя</span>
                        <span style={{ marginLeft: 'auto' }}>Текущее действие</span>
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="glass-panel" style={{ padding: '60px', textItems: 'center', textAlign: 'center', color: 'var(--text-secondary)' }}>
                  <h3>Выберите аномальный инцидент из фида слева для просмотра графиков и разбора инцидента.</h3>
                </div>
              )}

              {}
              <div className="glass-panel" style={{ padding: '24px', marginTop: '30px' }}>
                <h3 style={{ marginBottom: '16px' }}>Глобальный поток событий CloudTrail (Потоковый аудит SOC)</h3>
                <div style={{ maxHeight: '350px', overflowY: 'auto' }}>
                  <table className="custom-table">
                    <thead>
                      <tr>
                        <th>Время</th>
                        <th>Пользователь</th>
                        <th>Роль</th>
                        <th>Сервис (Source)</th>
                        <th>Событие (Event Name)</th>
                        <th>IP-адрес</th>
                        <th>Статус</th>
                      </tr>
                    </thead>
                    <tbody>
                      {adminLogs.map(l => (
                        <tr key={l.id} style={{ borderLeft: l.is_anomaly ? '3px solid var(--danger)' : 'none' }}>
                          <td><code>{l.eventTime}</code></td>
                          <td><strong>{l.userName}</strong></td>
                          <td><span className="role-badge" style={{ fontSize: '0.7rem' }}>{l.role}</span></td>
                          <td><code>{l.eventSource}</code></td>
                          <td><strong>{l.eventName}</strong></td>
                          <td><code>{l.ip}</code></td>
                          <td>
                            <span className={`status-indicator ${l.status === 'Success' ? 'success' : 'denied'}`}>
                              {l.status === 'Success' ? 'Успешно' : 'AccessDenied'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
