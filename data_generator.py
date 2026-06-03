import os
import random
from datetime import datetime, timedelta

import numpy as np
import pandas as pd

RESOURCES = [
    '/home', '/dashboard', '/profile', '/reports',
    '/api/users', '/api/data', '/files', '/settings',
    '/admin', '/admin/config', '/api/admin', '/secret',
]
SENSITIVE_RESOURCES = {'/admin', '/admin/config', '/api/admin', '/secret'}
ACTIONS = ['GET', 'POST', 'PUT', 'DELETE', 'login', 'logout']
PUBLIC_RESOURCES = [r for r in RESOURCES if r not in SENSITIVE_RESOURCES]


def _random_ip():
    return f"{random.randint(10, 192)}.{random.randint(0, 255)}" \
           f".{random.randint(0, 255)}.{random.randint(1, 254)}"


def _append(records, ts, user, ip, action, resource, status):
    records.append({
        'timestamp': ts,
        'user_id': user,
        'ip_address': ip,
        'action': action,
        'resource': resource,
        'status': status,
    })


def generate_logs(n_normal=15, n_suspicious=5, n_days=7,
                  seed=42, output_file='data/access_logs.csv'):
    """Генерує синтетичні логи доступу з вбудованими аномаліями."""
    random.seed(seed)
    np.random.seed(seed)

    records = []
    start = datetime(2024, 1, 1)

    normal_users = [f'user_{i:03d}' for i in range(1, n_normal + 1)]
    susp_users = [f'user_{i:03d}' for i in range(n_normal + 1, n_normal + n_suspicious + 1)]

    # --- Нормальна поведінка ---
    for user in normal_users:
        home_ip = _random_ip()
        for day in range(n_days):
            date = start + timedelta(days=day)
            for _ in range(random.randint(20, 50)):
                ts = date + timedelta(
                    hours=random.randint(8, 17),
                    minutes=random.randint(0, 59),
                    seconds=random.randint(0, 59),
                )
                ip = home_ip if random.random() > 0.08 else _random_ip()
                status = 'success' if random.random() > 0.05 else 'failed'
                _append(records, ts, user, ip, 'GET',
                        random.choice(PUBLIC_RESOURCES), status)

    # --- Аномалія 1: Брутфорс-атака ---
    bf_user = susp_users[0]
    bf_ip = _random_ip()
    for day in range(n_days):
        date = start + timedelta(days=day)
        for _ in range(20):
            ts = date + timedelta(hours=random.randint(9, 17), minutes=random.randint(0, 59))
            _append(records, ts, bf_user, bf_ip, 'GET', random.choice(PUBLIC_RESOURCES), 'success')
        if day % 2 == 0:
            atk_h, atk_m = random.randint(0, 23), random.randint(0, 49)
            for i in range(random.randint(15, 30)):
                ts = date + timedelta(hours=atk_h, minutes=atk_m, seconds=i * 18)
                _append(records, ts, bf_user, _random_ip(), 'login', '/login', 'failed')

    # --- Аномалія 2: Нічна активність ---
    night_user = susp_users[1]
    night_ip = _random_ip()
    for day in range(n_days):
        date = start + timedelta(days=day)
        for _ in range(20):
            ts = date + timedelta(hours=random.randint(9, 17), minutes=random.randint(0, 59))
            _append(records, ts, night_user, night_ip, 'GET', random.choice(PUBLIC_RESOURCES), 'success')
        for _ in range(random.randint(12, 25)):
            ts = date + timedelta(hours=random.randint(0, 5), minutes=random.randint(0, 59))
            resource = random.choice(list(SENSITIVE_RESOURCES)) if random.random() > 0.4 \
                else random.choice(PUBLIC_RESOURCES)
            _append(records, ts, night_user, night_ip,
                    random.choice(['GET', 'POST', 'DELETE']), resource, 'success')

    # --- Аномалія 3: Стрибки IP ---
    ip_user = susp_users[2]
    for day in range(n_days):
        date = start + timedelta(days=day)
        day_ips = [_random_ip() for _ in range(random.randint(6, 10))]
        for _ in range(40):
            ts = date + timedelta(hours=random.randint(8, 20), minutes=random.randint(0, 59))
            _append(records, ts, ip_user, random.choice(day_ips),
                    'GET', random.choice(RESOURCES), 'success')

    # --- Аномалія 4: Висока частота (витік даних) ---
    hf_user = susp_users[3]
    hf_ip = _random_ip()
    for day in range(n_days):
        date = start + timedelta(days=day)
        if day % 2 == 0:
            burst_h = random.randint(10, 15)
            for _ in range(random.randint(160, 280)):
                ts = date + timedelta(
                    hours=burst_h,
                    minutes=random.randint(0, 59),
                    seconds=random.randint(0, 59),
                )
                _append(records, ts, hf_user, hf_ip, 'GET',
                        random.choice(['/api/data', '/files', '/reports']), 'success')
        else:
            for _ in range(25):
                ts = date + timedelta(hours=random.randint(9, 17), minutes=random.randint(0, 59))
                _append(records, ts, hf_user, hf_ip, 'GET', random.choice(PUBLIC_RESOURCES), 'success')

    # --- Аномалія 5: Доступ до захищених ресурсів ---
    sens_user = susp_users[4]
    sens_ip = _random_ip()
    for day in range(n_days):
        date = start + timedelta(days=day)
        for _ in range(35):
            ts = date + timedelta(hours=random.randint(9, 18), minutes=random.randint(0, 59))
            resource = random.choice(list(SENSITIVE_RESOURCES)) if random.random() > 0.35 \
                else random.choice(PUBLIC_RESOURCES)
            _append(records, ts, sens_user, sens_ip,
                    random.choice(['GET', 'POST', 'DELETE', 'PUT']), resource, 'success')

    df = pd.DataFrame(records).sort_values('timestamp').reset_index(drop=True)
    os.makedirs(os.path.dirname(output_file) or '.', exist_ok=True)
    df.to_csv(output_file, index=False)
    return df


if __name__ == '__main__':
    df = generate_logs()
    print(f'Згенеровано {len(df)} записів у data/access_logs.csv')
    print(df.head())
