from datetime import timedelta

import pandas as pd

SENSITIVE_RESOURCES = {'/admin', '/admin/config', '/api/admin', '/secret'}


class LogAnalyzer:
    """Аналізує логи доступу та виявляє підозрілі патерни поведінки."""

    def __init__(self, df: pd.DataFrame):
        self.df = df.copy()
        self.df['timestamp'] = pd.to_datetime(self.df['timestamp'])
        self.df['hour'] = self.df['timestamp'].dt.hour
        self.df['date'] = self.df['timestamp'].dt.date

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _sliding_window_max(timestamps: list, window: timedelta) -> int:
        """Алгоритм двох вказівників: максимум подій у ковзному вікні за O(n)."""
        if not timestamps:
            return 0
        ts = sorted(timestamps)
        max_count = left = 0
        for right in range(len(ts)):
            while ts[right] - ts[left] > window:
                left += 1
            max_count = max(max_count, right - left + 1)
        return max_count

    # ------------------------------------------------------------------ detectors

    def detect_brute_force(self, threshold: int = 5, window_minutes: int = 10) -> dict:
        """Виявляє брутфорс: ≥threshold невдалих входів за window_minutes хв."""
        failed = self.df[self.df['status'] == 'failed']
        window = timedelta(minutes=window_minutes)
        result = {}

        for user, group in failed.groupby('user_id'):
            max_count = self._sliding_window_max(group['timestamp'].tolist(), window)
            if max_count >= threshold:
                result[user] = {
                    'type': 'Брутфорс-атака',
                    'details': f'{max_count} невдалих спроб за {window_minutes} хв',
                    'severity': min(10, (max_count // threshold) * 3),
                }
        return result

    def detect_night_access(self, start_hour: int = 0, end_hour: int = 6) -> dict:
        """Виявляє підозрілу нічну активність (статистичне відхилення)."""
        night = self.df[self.df['hour'].between(start_hour, end_hour - 1)]
        counts = night.groupby('user_id').size()
        if counts.empty:
            return {}

        threshold = counts.mean() + 1.5 * counts.std() if len(counts) > 1 else 5
        result = {}
        for user, count in counts.items():
            if count >= max(5, threshold):
                result[user] = {
                    'type': 'Нічна активність',
                    'details': f'{count} запитів між {start_hour}:00 та {end_hour}:00',
                    'severity': min(10, count // 5),
                }
        return result

    def detect_ip_hopping(self, threshold: int = 3) -> dict:
        """Виявляє вхід з незвично великої кількості IP-адрес за добу."""
        result = {}
        per_day = (
            self.df.groupby(['user_id', 'date'])['ip_address']
            .nunique()
        )
        for (user, date), n_ips in per_day.items():
            if n_ips >= threshold:
                prev = result.get(user, {}).get('severity', 0)
                if n_ips > prev:
                    result[user] = {
                        'type': 'Зміна IP-адреси',
                        'details': f'{n_ips} різних IP-адрес за {date}',
                        'severity': min(10, n_ips),
                    }
        return result

    def detect_high_frequency(self, threshold: int = 100, window_hours: int = 1) -> dict:
        """Виявляє аномально високу частоту запитів (ознака витоку даних)."""
        window = timedelta(hours=window_hours)
        result = {}

        for user, group in self.df.groupby('user_id'):
            max_count = self._sliding_window_max(group['timestamp'].tolist(), window)
            if max_count >= threshold:
                result[user] = {
                    'type': 'Висока частота запитів',
                    'details': f'{max_count} запитів за {window_hours} год',
                    'severity': min(10, (max_count // threshold) * 3),
                }
        return result

    def detect_sensitive_access(self,
                                threshold_ratio: float = 0.3,
                                min_count: int = 5) -> dict:
        """Виявляє надмірний доступ до захищених ресурсів."""
        user_total = self.df.groupby('user_id').size()
        sensitive_df = self.df[self.df['resource'].isin(SENSITIVE_RESOURCES)]
        user_sensitive = sensitive_df.groupby('user_id').size()

        result = {}
        for user, count in user_sensitive.items():
            if count < min_count:
                continue
            ratio = count / user_total[user]
            if ratio >= threshold_ratio:
                result[user] = {
                    'type': 'Доступ до захищених ресурсів',
                    'details': (f'{count} запитів до захищених ресурсів '
                                f'({ratio * 100:.0f}% від загальних)'),
                    'severity': min(10, int(ratio * 10)),
                }
        return result

    # ------------------------------------------------------------------ report

    def get_risk_report(self) -> pd.DataFrame:
        """Об'єднує всі детектори у зведений звіт ризиків."""
        detectors = [
            self.detect_brute_force,
            self.detect_night_access,
            self.detect_ip_hopping,
            self.detect_high_frequency,
            self.detect_sensitive_access,
        ]

        all_detections: dict[str, list] = {}
        for detector in detectors:
            try:
                for user, info in detector().items():
                    all_detections.setdefault(user, []).append(info)
            except Exception:
                continue

        rows = []
        for user, detections in all_detections.items():
            total_severity = sum(d['severity'] for d in detections)
            risk_score = min(100, total_severity * 10)
            risk_level = (
                'Критичний' if risk_score >= 70 else
                'Високий' if risk_score >= 40 else
                'Середній'
            )
            rows.append({
                'user_id': user,
                'risk_score': risk_score,
                'risk_level': risk_level,
                'patterns': len(detections),
                'details': '; '.join(
                    f"[{d['type']}] {d['details']}" for d in detections
                ),
            })

        if not rows:
            return pd.DataFrame(
                columns=['user_id', 'risk_score', 'risk_level', 'patterns', 'details']
            )
        return (
            pd.DataFrame(rows)
            .sort_values('risk_score', ascending=False)
            .reset_index(drop=True)
        )

    def get_statistics(self) -> dict:
        """Повертає загальну статистику логів."""
        return {
            'total_records': len(self.df),
            'unique_users': self.df['user_id'].nunique(),
            'unique_ips': self.df['ip_address'].nunique(),
            'failed_ratio': (self.df['status'] == 'failed').mean(),
            'date_range': (
                f"{self.df['timestamp'].min().date()} "
                f"— {self.df['timestamp'].max().date()}"
            ),
            'sensitive_access_count': int(
                self.df['resource'].isin(SENSITIVE_RESOURCES).sum()
            ),
        }
