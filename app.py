import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from analyzer import SENSITIVE_RESOURCES, LogAnalyzer
from data_generator import generate_logs

# ================================================================== page setup

st.set_page_config(
    page_title='CyberGuard — Аналіз логів доступу',
    page_icon='🛡️',
    layout='wide',
    initial_sidebar_state='expanded',
)

# ================================================================== custom CSS

st.markdown("""
<style>
/* ---- кастомні картки KPI ---- */
.kpi-card {
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 18px 20px;
    text-align: center;
    transition: border-color .2s, transform .2s;
}
.kpi-card:hover {
    border-color: #3b82f6;
    transform: translateY(-2px);
}
.kpi-value { font-size: 1.9rem; font-weight: 700; color: #60a5fa; }
.kpi-label { font-size: 0.75rem; color: #94a3b8; margin-top: 4px; letter-spacing: .03em; }

/* ---- hero-блок ---- */
.hero {
    background: linear-gradient(135deg, #1e3a5f 0%, #1e40af 100%);
    border-radius: 14px;
    padding: 28px 36px;
    margin-bottom: 24px;
    border: 1px solid #2563eb44;
}
.hero h1 { margin: 0; font-size: 1.75rem; color: #fff; }
.hero p  { margin: 6px 0 0; color: #bfdbfe; font-size: 0.9rem; }

/* ---- заголовки секцій ---- */
.section-title {
    font-size: 1.05rem; font-weight: 700; color: #93c5fd;
    border-left: 3px solid #3b82f6;
    padding-left: 10px; margin: 24px 0 12px;
}

/* ---- рядки ризику ---- */
.risk-row {
    display: flex; align-items: center; gap: 12px;
    background: #1e293b;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 8px;
}
.risk-user { font-weight: 600; font-size: .95rem; min-width: 90px; color: #e2e8f0; }
.risk-bar-bg {
    flex: 1; background: #0f172a;
    border-radius: 6px; height: 8px; overflow: hidden;
}
.risk-bar-fill { height: 100%; border-radius: 6px; }
.risk-score { font-weight: 700; font-size: .95rem; min-width: 52px;
              text-align: right; color: #e2e8f0; }
.risk-badge {
    border-radius: 20px; padding: 2px 10px;
    font-size: 0.72rem; font-weight: 600; white-space: nowrap;
}
.badge-critical { background: #450a0a; color: #fca5a5; border: 1px solid #7f1d1d; }
.badge-high     { background: #431407; color: #fdba74; border: 1px solid #7c2d12; }
.badge-medium   { background: #422006; color: #fde68a; border: 1px solid #78350f; }

/* ---- badge ризику у деталях ---- */
.badge-critical-lg { background:#450a0a; color:#fca5a5;
    border:1px solid #7f1d1d; border-radius:20px; padding:4px 14px;
    font-size:.85rem; font-weight:600; }
.badge-high-lg { background:#431407; color:#fdba74;
    border:1px solid #7c2d12; border-radius:20px; padding:4px 14px;
    font-size:.85rem; font-weight:600; }
.badge-medium-lg { background:#422006; color:#fde68a;
    border:1px solid #78350f; border-radius:20px; padding:4px 14px;
    font-size:.85rem; font-weight:600; }

/* ---- блоки ризику/успіху ---- */
.alert-danger {
    background: #1a0a0a; border: 1px solid #7f1d1d;
    border-radius: 12px; padding: 18px 22px; margin-top: 14px;
}
.alert-success {
    background: #0a1a0a; border: 1px solid #14532d;
    border-radius: 12px; padding: 18px 22px; margin-top: 14px; color: #86efac;
}

/* ---- приховати footer ---- */
footer { visibility: hidden; }
</style>
""", unsafe_allow_html=True)

# ================================================================== hero header

st.markdown("""
<div class="hero">
  <h1>🛡️ CyberGuard — Аналіз логів доступу</h1>
  <p>Автоматичне виявлення підозрілих патернів поведінки користувачів</p>
</div>
""", unsafe_allow_html=True)

# ================================================================== sidebar

with st.sidebar:
    st.markdown("### ⚙️ Налаштування")
    data_source = st.radio(
        'Джерело даних',
        ['🔧 Згенерувати тестові логи', '📂 Завантажити CSV-файл'],
        label_visibility='collapsed',
    )
    st.divider()

df: pd.DataFrame | None = None

if '🔧' in data_source:
    with st.sidebar:
        st.markdown("**Параметри генерації**")
        n_normal = st.slider('Звичайних користувачів', 5, 30, 15)
        n_susp   = st.slider('Підозрілих користувачів', 1, 10, 5)
        n_days   = st.slider('Кількість днів', 1, 30, 7)
        st.divider()
        generate_btn = st.button('▶ Згенерувати дані', use_container_width=True)

    if generate_btn:
        with st.spinner('Генерація логів...'):
            try:
                df = generate_logs(n_normal, n_susp, n_days)
                st.session_state['df'] = df
                with st.sidebar:
                    st.success(f'Готово: {len(df):,} записів')
            except Exception as e:
                st.sidebar.error(f'Помилка: {e}')

    if df is None and 'df' in st.session_state:
        df = st.session_state['df']

    if df is None:
        st.info('👈 Натисніть **«Згенерувати дані»** у бічній панелі.')
        st.stop()
else:
    with st.sidebar:
        uploaded = st.file_uploader('Оберіть CSV-файл', type=['csv'])
    if uploaded is None:
        st.info('👈 Завантажте CSV-файл з логами доступу.')
        st.stop()
    try:
        df = pd.read_csv(uploaded)
        required = {'timestamp', 'user_id', 'ip_address', 'action', 'resource', 'status'}
        missing = required - set(df.columns)
        if missing:
            st.error(f'Відсутні стовпці: {missing}')
            st.stop()
    except Exception as e:
        st.error(f'Помилка читання: {e}')
        st.stop()

# ================================================================== analysis

try:
    analyzer     = LogAnalyzer(df)
    stats        = analyzer.get_statistics()
    risk_report  = analyzer.get_risk_report()
except Exception as e:
    st.error(f'Помилка аналізу: {e}')
    st.stop()

suspicious_users = set(risk_report['user_id']) if not risk_report.empty else set()

df_plot = df.copy()
df_plot['timestamp'] = pd.to_datetime(df_plot['timestamp'])
df_plot['hour'] = df_plot['timestamp'].dt.hour

# ================================================================== KPI cards

st.markdown('<div class="section-title">📊 Загальна статистика</div>', unsafe_allow_html=True)

kpi_cols = st.columns(5)
kpis = [
    (f"{stats['total_records']:,}", "Всього записів"),
    (str(stats['unique_users']),    "Користувачів"),
    (str(stats['unique_ips']),      "Унікальних IP"),
    (f"{stats['failed_ratio']*100:.1f}%", "Невдалих запитів"),
    (str(stats['sensitive_access_count']), "Звернень до захищених ресурсів"),
]
for col, (val, label) in zip(kpi_cols, kpis):
    with col:
        st.markdown(f"""
        <div class="kpi-card">
          <div class="kpi-value">{val}</div>
          <div class="kpi-label">{label}</div>
        </div>""", unsafe_allow_html=True)

st.caption(f"🗓 Часовий діапазон: {stats['date_range']}")

# ================================================================== risk report

st.markdown('<div class="section-title">🚨 Звіт про підозрілих користувачів</div>',
            unsafe_allow_html=True)

if risk_report.empty:
    st.success('✅ Підозрілих патернів не виявлено.')
else:
    n_found  = len(risk_report)
    critical = int((risk_report['risk_level'] == 'Критичний').sum())
    high     = int((risk_report['risk_level'] == 'Високий').sum())
    medium   = int((risk_report['risk_level'] == 'Середній').sum())

    a1, a2, a3, a4 = st.columns(4)
    a1.markdown(f"""<div class="kpi-card">
        <div class="kpi-value" style="color:#f87171">{n_found}</div>
        <div class="kpi-label">Підозрілих користувачів</div></div>""",
        unsafe_allow_html=True)
    a2.markdown(f"""<div class="kpi-card">
        <div class="kpi-value" style="color:#f87171">{critical}</div>
        <div class="kpi-label">🔴 Критичний ризик</div></div>""",
        unsafe_allow_html=True)
    a3.markdown(f"""<div class="kpi-card">
        <div class="kpi-value" style="color:#fb923c">{high}</div>
        <div class="kpi-label">🟠 Високий ризик</div></div>""",
        unsafe_allow_html=True)
    a4.markdown(f"""<div class="kpi-card">
        <div class="kpi-value" style="color:#fbbf24">{medium}</div>
        <div class="kpi-label">🟡 Середній ризик</div></div>""",
        unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    BADGE = {
        'Критичний': ('badge-critical', '🔴 Критичний'),
        'Високий':   ('badge-high',     '🟠 Високий'),
        'Середній':  ('badge-medium',   '🟡 Середній'),
    }
    BAR_COLOR = {
        'Критичний': 'linear-gradient(90deg,#dc2626,#f87171)',
        'Високий':   'linear-gradient(90deg,#ea580c,#fb923c)',
        'Середній':  'linear-gradient(90deg,#ca8a04,#fbbf24)',
    }

    for _, row in risk_report.iterrows():
        level     = row['risk_level']
        badge_cls, badge_lbl = BADGE.get(level, ('badge-medium', level))
        bar_style = BAR_COLOR.get(level, '#fbbf24')
        fill_pct  = row['risk_score']
        st.markdown(f"""
        <div class="risk-row">
          <div class="risk-user">👤 {row['user_id']}</div>
          <div class="risk-bar-bg">
            <div class="risk-bar-fill"
                 style="width:{fill_pct}%;background:{bar_style}"></div>
          </div>
          <div class="risk-score">{fill_pct}/100</div>
          <span class="risk-badge {badge_cls}">{badge_lbl}</span>
          <span style="color:#6b7280;font-size:.75rem">
            {row['patterns']} патерн{'и' if row['patterns']>1 else ''}
          </span>
        </div>""", unsafe_allow_html=True)

    with st.expander('📋 Детальна таблиця'):
        ICON_MAP = {'Критичний': '🔴', 'Високий': '🟠', 'Середній': '🟡'}
        display = risk_report.copy()
        display['risk_level'] = display['risk_level'].map(
            lambda v: f"{ICON_MAP.get(v,'')} {v}"
        )
        st.dataframe(display, use_container_width=True, hide_index=True)

# ================================================================== charts

ACCENT = '#3b82f6'
DANGER = '#ef4444'
BG     = '#0f172a'
PAPER  = '#1e293b'
TEXT   = '#e2e8f0'
GRID   = '#334155'

PLOTLY_BASE = dict(
    paper_bgcolor=BG, plot_bgcolor=PAPER,
    font=dict(color=TEXT, family='sans-serif'),
    xaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
    yaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
    margin=dict(l=10, r=10, t=40, b=10),
    legend=dict(bgcolor='rgba(0,0,0,0)', bordercolor=GRID),
)

def autoplay_chart(fig, height: int = 480, frame_ms: int = 700) -> None:
    """Рендерить Plotly-графік з автоматичним циклічним відтворенням анімації."""
    html = fig.to_html(include_plotlyjs='cdn', full_html=True)
    inject = f"""
    <style>
      /* приховуємо повзунок і кнопки керування Plotly */
      .slider-container,
      .updatemenu-container,
      .updatemenu-header,
      g.updatemenu {{ display: none !important; }}
    </style>
    <script>
    (function loop() {{
        var gd = document.querySelector('.plotly-graph-div');
        if (!gd || typeof Plotly === 'undefined') {{
            setTimeout(loop, 100);
            return;
        }}
        function play() {{
            Plotly.animate(gd, null, {{
                frame: {{duration: {frame_ms}, redraw: true}},
                transition: {{duration: Math.round({frame_ms} * 0.55)}},
                mode: 'afterall'
            }}).then(function() {{
                setTimeout(play, 800);
            }});
        }}
        setTimeout(play, 400);
    }})();
    </script>
    """
    html = html.replace('</body>', inject + '</body>')
    components.html(html, height=height, scrolling=False)


st.markdown('<div class="section-title">📈 Візуалізація</div>', unsafe_allow_html=True)

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    '🕐 Активність за годинами',
    '📅 Динаміка по днях',
    '❌ Невдалі входи',
    '🌐 IP-адреси',
    '📁 Ресурси',
])

with tab1:
    # Анімований бар-чарт: активність по годинах, анімація по даті
    df_plot['date_str'] = df_plot['timestamp'].dt.date.astype(str)
    anim_data = (
        df_plot.groupby(['date_str', 'hour', 'status'])
        .size().reset_index(name='count')
    )
    anim_data['label'] = anim_data['status'].map(
        {'success': 'Успішні', 'failed': 'Невдалі'}
    )
    fig = px.bar(
        anim_data, x='hour', y='count', color='label',
        animation_frame='date_str', barmode='group',
        color_discrete_map={'Успішні': ACCENT, 'Невдалі': DANGER},
        labels={'hour': 'Година доби', 'count': 'Запитів', 'label': ''},
        title='Активність за годинами (анімація по датах)',
    )
    fig.add_vrect(x0=-0.5, x1=5.5, fillcolor=DANGER,
                  opacity=0.08, line_width=0,
                  annotation_text='🌙 Ніч', annotation_position='top left',
                  annotation_font_color='#f87171')
    fig.update_layout(**PLOTLY_BASE, updatemenus=[], sliders=[])
    autoplay_chart(fig, height=450, frame_ms=600)

with tab2:
    # Лінійний графік — динаміка запитів по днях з анімацією накопичення
    daily = (
        df_plot.groupby(['date_str', 'status'])
        .size().reset_index(name='count')
    )
    daily['label'] = daily['status'].map(
        {'success': 'Успішні', 'failed': 'Невдалі'}
    )
    # Кумулятивна анімація
    dates = sorted(daily['date_str'].unique())
    frames = []
    for i, d in enumerate(dates):
        subset = daily[daily['date_str'] <= d]
        frames.append(go.Frame(
            data=[
                go.Scatter(
                    x=subset[subset['label'] == lbl]['date_str'],
                    y=subset[subset['label'] == lbl]['count'],
                    mode='lines+markers', name=lbl,
                    line=dict(color=c, width=2.5),
                    marker=dict(size=7),
                )
                for lbl, c in [('Успішні', ACCENT), ('Невдалі', DANGER)]
            ],
            name=d,
        ))

    init = daily[daily['date_str'] == dates[0]]
    fig2 = go.Figure(
        data=[
            go.Scatter(
                x=init[init['label'] == lbl]['date_str'],
                y=init[init['label'] == lbl]['count'],
                mode='lines+markers', name=lbl,
                line=dict(color=c, width=2.5),
                marker=dict(size=7),
            )
            for lbl, c in [('Успішні', ACCENT), ('Невдалі', DANGER)]
        ],
        frames=frames,
    )
    fig2.update_layout(
        **PLOTLY_BASE,
        title='Динаміка запитів по днях',
        xaxis_title='Дата', yaxis_title='Кількість запитів',
        updatemenus=[], sliders=[],
    )
    autoplay_chart(fig2, height=480, frame_ms=700)

with tab3:
    failed_df = (
        df_plot[df_plot['status'] == 'failed']
        .groupby('user_id').size().reset_index(name='count')
        .sort_values('count', ascending=True).tail(10)
    )
    failed_df['type'] = failed_df['user_id'].apply(
        lambda u: '⚠️ Підозрілий' if u in suspicious_users else '✅ Звичайний'
    )
    fig3 = px.bar(
        failed_df, x='count', y='user_id', color='type',
        orientation='h',
        color_discrete_map={'⚠️ Підозрілий': DANGER, '✅ Звичайний': ACCENT},
        text='count',
        labels={'count': 'Невдалих запитів', 'user_id': 'Користувач', 'type': ''},
        title='Топ-10 за невдалими запитами',
    )
    fig3.update_traces(textposition='outside')
    fig3.update_layout(**PLOTLY_BASE)
    st.plotly_chart(fig3, use_container_width=True)

with tab4:
    ip_df = (
        df_plot.groupby('user_id')['ip_address']
        .nunique().reset_index(name='unique_ips')
        .sort_values('unique_ips', ascending=False).head(20)
    )
    ip_df['type'] = ip_df['user_id'].apply(
        lambda u: '⚠️ Підозрілий' if u in suspicious_users else '✅ Звичайний'
    )
    fig4 = px.bar(
        ip_df, x='user_id', y='unique_ips', color='type',
        color_discrete_map={'⚠️ Підозрілий': DANGER, '✅ Звичайний': ACCENT},
        text='unique_ips',
        labels={'unique_ips': 'Унікальних IP', 'user_id': 'Користувач', 'type': ''},
        title='Кількість унікальних IP-адрес на користувача',
    )
    fig4.update_traces(textposition='outside')
    fig4.update_layout(**PLOTLY_BASE, xaxis_tickangle=-40)
    st.plotly_chart(fig4, use_container_width=True)

with tab5:
    res_df = (
        df_plot.groupby('resource').size().reset_index(name='count')
        .sort_values('count').tail(14)
    )
    res_df['type'] = res_df['resource'].apply(
        lambda r: '🔒 Захищений' if r in SENSITIVE_RESOURCES else '🌐 Публічний'
    )
    fig5 = px.bar(
        res_df, x='count', y='resource', color='type',
        orientation='h',
        color_discrete_map={'🔒 Захищений': DANGER, '🌐 Публічний': ACCENT},
        text='count',
        labels={'count': 'Звернень', 'resource': 'Ресурс', 'type': ''},
        title='Топ ресурсів за кількістю звернень',
    )
    fig5.update_traces(textposition='outside')
    fig5.update_layout(**PLOTLY_BASE)
    st.plotly_chart(fig5, use_container_width=True)

# ================================================================== user detail

st.markdown('<div class="section-title">🔍 Детальний аналіз користувача</div>',
            unsafe_allow_html=True)

all_users = sorted(df_plot['user_id'].unique())
susp_first = sorted(suspicious_users) + [u for u in all_users if u not in suspicious_users]
selected_user = st.selectbox('Оберіть користувача:', susp_first,
                             format_func=lambda u: f"⚠️ {u}" if u in suspicious_users else u)

user_df = df_plot[df_plot['user_id'] == selected_user].copy()

u1, u2, u3, u4 = st.columns(4)
for col, (val, label) in zip([u1, u2, u3, u4], [
    (len(user_df),                                  'Всього запитів'),
    (user_df['ip_address'].nunique(),               'Унікальних IP'),
    (int((user_df['status'] == 'failed').sum()),    'Невдалих входів'),
    (int(user_df['hour'].between(0, 5).sum()),      'Нічних запитів (0–6)'),
]):
    with col:
        st.markdown(f"""
        <div class="kpi-card">
          <div class="kpi-value">{val}</div>
          <div class="kpi-label">{label}</div>
        </div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# Теплова карта (Plotly)
user_df['date_str'] = user_df['timestamp'].dt.date.astype(str)
heatmap_raw = (
    user_df.groupby(['date_str', 'hour'])
    .size().reset_index(name='count')
)
if not heatmap_raw.empty:
    fig_h = px.density_heatmap(
        heatmap_raw, x='hour', y='date_str', z='count',
        color_continuous_scale='Blues',
        labels={'hour': 'Година доби', 'date_str': 'Дата', 'count': 'Запитів'},
        title=f'Теплова карта активності — {selected_user}',
        nbinsx=24,
    )
    fig_h.update_layout(
        **PLOTLY_BASE,
        coloraxis_colorbar=dict(title='Запитів', tickfont=dict(color=TEXT)),
    )
    st.plotly_chart(fig_h, use_container_width=True)

# Блок ризику
if selected_user in suspicious_users:
    row = risk_report[risk_report['user_id'] == selected_user].iloc[0]
    level   = row['risk_level']
    badge_cls, badge_lbl = BADGE.get(level, ('badge-medium', level))
    bar_col = BAR_COLOR.get(level, '#fbbf24')
    score   = row['risk_score']
    badge_lg_cls = badge_cls.replace('badge-', 'badge-') + '-lg'
    patterns_html = ''.join(
        f"<li style='margin:5px 0;color:#cbd5e1'>{p.strip()}</li>"
        for p in row['details'].split(';') if p.strip()
    )
    st.markdown(f"""
    <div class="alert-danger">
      <div style="display:flex;align-items:center;gap:12px;margin-bottom:12px">
        <span class="{badge_lg_cls}">{badge_lbl}</span>
        <span style="color:#94a3b8;font-size:.85rem">
          Рівень ризику: <b style="color:#f87171">{score}/100</b>
        </span>
      </div>
      <div style="background:#0f172a;border-radius:6px;height:10px;overflow:hidden;margin-bottom:14px">
        <div style="height:100%;width:{score}%;background:{bar_col};border-radius:6px"></div>
      </div>
      <b style="color:#e2e8f0">Виявлені патерни:</b>
      <ul style="margin:8px 0 0;padding-left:20px">{patterns_html}</ul>
    </div>""", unsafe_allow_html=True)
else:
    st.markdown("""
    <div class="alert-success">
      ✅ &nbsp;<b>Підозрілої активності не виявлено</b>
    </div>""", unsafe_allow_html=True)

with st.expander('📋 Показати логи користувача'):
    st.dataframe(
        user_df[['timestamp', 'ip_address', 'action', 'resource', 'status']]
        .sort_values('timestamp'),
        use_container_width=True, hide_index=True,
    )

# ================================================================== export

st.markdown('<div class="section-title">💾 Експорт даних</div>', unsafe_allow_html=True)
e1, e2 = st.columns(2)

if not risk_report.empty:
    with e1:
        st.download_button(
            label='📥 Завантажити звіт ризиків (CSV)',
            data=risk_report.to_csv(index=False).encode('utf-8'),
            file_name='risk_report.csv', mime='text/csv',
            use_container_width=True,
        )
with e2:
    st.download_button(
        label='📥 Завантажити логи (CSV)',
        data=df.to_csv(index=False).encode('utf-8'),
        file_name='access_logs.csv', mime='text/csv',
        use_container_width=True,
    )

st.markdown("<br><div style='text-align:center;color:#374151;font-size:.8rem'>"
            "CyberGuard · Курсова робота · 2025</div>", unsafe_allow_html=True)
