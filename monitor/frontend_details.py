"""Read-only, on-demand environment evidence and instance-log Tk windows.

Importing this module does not import the backend or read any environment files.
The caller owns process DPI awareness. Geometry is physical-pixel scaled; fonts
remain unscaled points. Backend loaders run in daemon threads; only the creating
Tk thread consumes their Queue results. No start/stop/approve/write operation is
exposed here. Tests may inject scrubbed offline fixture loaders explicitly.
"""
from __future__ import annotations

import ctypes
import os
import queue
import threading
import tkinter as tk
from tkinter import ttk

INSTANCE_NAMES = {
    'native': 'Slot A · Primary', 'sandbox1': 'Slot B · Box 1',
    'sandbox2': 'Slot C · Box 2', 'sandbox3': 'Slot D · Box 3',
    'sandbox4': 'Slot E · Box 4', 'antigravity': 'Slot F · App 1',
    'antigravity_la': 'Slot G · App 2',
}
COLORS = {'pass': '#178653', 'fail': '#b82e35', 'unknown': '#986000'}
STATUS_WORDS = {'pass': '通过', 'fail': '不通过', 'unknown': '未确认'}
LOG_COLORS = {'green': 'pass', 'red': 'fail', 'amber': 'unknown'}
CATEGORIES = {'all': '全部来源', 'environment': '环境变化', 'guard': '守护判定', 'start': '安全启动'}
BG, INK, MUTED, BRAND = '#f4f1ee', '#24262b', '#5b6068', '#7a1420'
UNKNOWN = '未确认'
# Mirror the backend's local snapshot freshness boundary, not a new score.
SNAPSHOT_MAX_AGE_SECONDS = 15.0


def _validate_id(instance_id):
    if not isinstance(instance_id, str) or instance_id not in INSTANCE_NAMES:
        raise ValueError('未知实例；仅允许 native/sandbox1/sandbox2/sandbox3')
    return instance_id


def _display(value):
    """Readable allowlisted values, preserving every list member and zero."""
    if value is None or value == '' or value == [] or value == {}:
        return UNKNOWN
    if isinstance(value, (list, tuple)):
        return '\n'.join(_display(item) for item in value) or UNKNOWN
    if isinstance(value, dict):
        # Only callers' explicitly selected schema dictionaries reach here.
        return '\n'.join(f'{key}: {_display(item)}' for key, item in value.items()) or UNKNOWN
    return str(value)


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _items(value):
    return value if isinstance(value, list) else []


def _status(value):
    return value if value in STATUS_WORDS else 'unknown'


def _load_default_details(instance_id):
    # Deliberately lazy: called only inside an explicitly opened window's worker.
    from environment_details import load_details
    return load_details(instance_id)


def _load_default_logs(instance_id, limit=500, category='all'):
    from environment_details import load_logs
    return load_logs(instance_id, limit=limit, category=category)


def _effective_dpi(window):
    dpi = 96.0
    if os.name == 'nt':
        user32 = ctypes.windll.user32
        try:
            get_dpi = user32.GetDpiForWindow
            get_dpi.argtypes = (ctypes.c_void_p,)
            get_dpi.restype = ctypes.c_uint
            dpi = max(dpi, float(get_dpi(window.winfo_id())), float(user32.GetDpiForSystem()))
        except (AttributeError, OSError, TypeError):
            pass
    else:
        dpi = max(dpi, float(window.winfo_fpixels('1i')))
    return dpi


class _ReadOnlyWindow:
    def __init__(self, parent, instance_id, kind):
        self.instance_id = _validate_id(instance_id)
        self._tk_thread = threading.get_ident()
        self._closed, self.loading = False, False
        self._generation = 0
        self._results = queue.Queue()
        self._poll_after = None
        self._refresh_after = None
        self.render_thread_id = None
        self.window = tk.Toplevel(parent)
        self.window.title(f'{INSTANCE_NAMES[instance_id]} · {instance_id} · {kind}')
        self.window.configure(background=BG)
        self.ui_dpi = _effective_dpi(self.window)
        self.ui_scale = self.ui_dpi / 96.0
        width = min(self.px(1000), max(self.px(560), self.window.winfo_screenwidth() - self.px(48)))
        height = min(self.px(760), max(self.px(360), self.window.winfo_screenheight() - self.px(80)))
        self.window.geometry(f'{width}x{height}')
        self.window.minsize(min(self.px(560), width), min(self.px(360), height))
        self.window.protocol('WM_DELETE_WINDOW', self.close)
        self.window.bind('<Destroy>', self._on_destroy, add='+')
        self.window.grid_columnconfigure(0, weight=1)
        self.body_font = ('Microsoft YaHei UI', 12)
        self.title_font = ('Microsoft YaHei UI', 18, 'bold')
        header = tk.Frame(self.window, bg=BRAND)
        header.grid(row=0, column=0, sticky='ew')
        header.grid_columnconfigure(0, weight=1)
        self.title_label = tk.Label(header, text=f'{INSTANCE_NAMES[instance_id]} · {kind}',
                                    bg=BRAND, fg='white', font=self.title_font, anchor='w', justify='left')
        self.title_label.grid(row=0, column=0, sticky='ew', padx=self.px(16), pady=self.px(10))
        self.status_var = tk.StringVar(value='未确认 · 尚未读取数据')
        self.status_label = tk.Label(self.window, textvariable=self.status_var, bg=BG, fg=COLORS['unknown'],
                                     font=self.body_font, anchor='w', justify='left')
        self.status_label.grid(row=1, column=0, sticky='ew', padx=self.px(14), pady=self.px(5))
        self._wrap_labels = [self.title_label, self.status_label]
        self.window.bind('<Configure>', self._resize_wrap, add='+')
        self._poll_after = self.window.after(30, self._poll)

    def px(self, logical):
        return max(1, round(logical * self.ui_scale))

    def _assert_tk_thread(self):
        if threading.get_ident() != self._tk_thread:
            raise RuntimeError('Tk operations must stay on the creating thread')

    def _resize_wrap(self, event):
        if event.widget is self.window:
            for label in self._wrap_labels:
                label.configure(wraplength=max(self.px(200), event.width - self.px(36)))

    def _button(self, parent, text, command):
        return tk.Button(parent, text=text, command=command, font=self.body_font,
                         bg='white', fg=BRAND, activebackground='#f2d7da',
                         padx=self.px(10), pady=self.px(4), relief='solid', borderwidth=self.px(1))

    def _text(self, parent):
        frame = tk.Frame(parent, bg=BG)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        text = tk.Text(frame, font=self.body_font, wrap='word', bg='white', fg=INK,
                       padx=self.px(14), pady=self.px(10), relief='flat',
                       borderwidth=0, cursor='arrow', state='disabled', takefocus=True,
                       spacing1=self.px(2), spacing3=self.px(5))
        scroll = ttk.Scrollbar(frame, orient='vertical', command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.grid(row=0, column=0, sticky='nsew')
        scroll.grid(row=0, column=1, sticky='ns')
        for status, color in COLORS.items():
            text.tag_configure(status, foreground=color)
        text.tag_configure('heading', font=('Microsoft YaHei UI', 13, 'bold'), foreground=BRAND)
        text.tag_configure('muted', foreground=MUTED)
        # Text class scrolling works under state=disabled; explicit page/end keys
        # also work without moving an editable insertion cursor.
        text.bind('<Next>', lambda event: self._scroll_key(text, 1))
        text.bind('<Prior>', lambda event: self._scroll_key(text, -1))
        text.bind('<Control-End>', lambda event: self._scroll_end(text, 1))
        text.bind('<Control-Home>', lambda event: self._scroll_end(text, 0))
        text.bind('<Button-1>', lambda event: text.focus_set(), add='+')
        return frame, text

    @staticmethod
    def _scroll_key(text, direction):
        text.yview_scroll(direction, 'pages')
        return 'break'

    @staticmethod
    def _scroll_end(text, fraction):
        text.yview_moveto(fraction)
        return 'break'

    @staticmethod
    def _replace(text, chunks):
        text.configure(state='normal')
        text.delete('1.0', 'end')
        for content, tag in chunks:
            text.insert('end', content, tag)
        # Tk already owns a terminal newline. Decorative trailing blank lines
        # otherwise push the actual last event above a one-line small viewport.
        while text.get('end-2c', 'end-1c') == '\n':
            text.delete('end-2c', 'end-1c')
        text.configure(state='disabled')
        text.yview_moveto(0)

    def _submit(self, loader, **kwargs):
        self._assert_tk_thread()
        if self._closed or self.loading:
            return False
        self._generation += 1
        generation, results, instance_id = self._generation, self._results, self.instance_id
        self.loading = True
        self._on_loading()
        self.status_var.set('读取中 · 后台只读查询；显示不是实时保证')
        self.refresh_button.configure(state='disabled')
        def worker():
            # No self/window/after/StringVar calls in this thread, including error paths.
            try:
                data = loader(instance_id, **kwargs)
                results.put((generation, data, None))
            except Exception as error:
                # Never echo exception messages that could contain an auth/config body.
                results.put((generation, None, f'读取失败（{type(error).__name__}）；状态未确认'))
        try:
            threading.Thread(target=worker, name=f'FuseMonitor-readonly-{instance_id}', daemon=True).start()
        except Exception as error:
            # Dispatch itself can fail before there is any worker to send a
            # result. Converge on the same main-thread unknown/error state.
            self.loading = False
            self.refresh_button.configure(state='normal')
            self._render_error(f'无法创建读取线程（{type(error).__name__}）；状态未确认，可只读刷新。')
            return False
        return True

    def _on_loading(self):
        """Each view withdraws prior state before starting an uncertain read."""
        pass

    def _poll(self):
        self._assert_tk_thread()
        self._poll_after = None
        if self._closed:
            return
        try:
            while True:
                generation, data, error = self._results.get_nowait()
                if generation != self._generation:
                    continue
                self.render_thread_id = threading.get_ident()
                try:
                    if error:
                        self._render_error(error)
                    elif not isinstance(data, dict):
                        self._render_error('数据格式无效；状态未确认')
                    elif data.get('id') != self.instance_id:
                        self._render_error('返回实例身份不一致；拒绝展示，状态未确认')
                    else:
                        self._render(data)
                except (TypeError, ValueError, KeyError):
                    self._render_error('数据字段格式无效；状态未确认')
                finally:
                    self.loading = False
                    self.refresh_button.configure(state='normal')
        except queue.Empty:
            pass
        if not self._closed:
            self._poll_after = self.window.after(30, self._poll)

    def _on_destroy(self, event):
        if event.widget is self.window:
            self._closed = True
            if self._poll_after is not None:
                try:
                    self.window.after_cancel(self._poll_after)
                except tk.TclError:
                    pass
                self._poll_after = None
            if self._refresh_after is not None:
                try:
                    self.window.after_cancel(self._refresh_after)
                except tk.TclError:
                    pass
                self._refresh_after = None

    def close(self):
        self._assert_tk_thread()
        if self._closed:
            return
        self._closed = True
        if self._poll_after is not None:
            self.window.after_cancel(self._poll_after)
            self._poll_after = None
        if self._refresh_after is not None:
            self.window.after_cancel(self._refresh_after)
            self._refresh_after = None
        self.window.destroy()


class DetailsWindow(_ReadOnlyWindow):
    """Inspectable readonly detail window; optional loaders are for offline tests."""
    def __init__(self, parent, instance_id, *, data_loader=None, log_loader=None, refresh_interval_ms=5000):
        if type(refresh_interval_ms) is not int or refresh_interval_ms < 50:
            raise ValueError('刷新间隔至少50毫秒')
        super().__init__(parent, instance_id, '环境详情')
        self.refresh_interval_ms = refresh_interval_ms
        self.data_loader = data_loader if data_loader is not None else _load_default_details
        self.log_loader = log_loader if log_loader is not None else _load_default_logs
        self.log_windows = []
        self.summary_var = tk.StringVar(value='本地检查通过分：未确认；覆盖率：未确认')
        summary_label = tk.Label(self.window, textvariable=self.summary_var, bg=BG, fg=INK,
                                 font=self.body_font, anchor='w', justify='left')
        summary_label.grid(row=2, column=0, sticky='ew', padx=self.px(14), pady=self.px(4))
        self.source_var = tk.StringVar(value='数据时间 / 来源：未确认')
        source_label = tk.Label(self.window, textvariable=self.source_var, bg=BG, fg=MUTED,
                                font=self.body_font, anchor='w', justify='left')
        self.source_label = source_label
        source_label.grid(row=3, column=0, sticky='ew', padx=self.px(14), pady=self.px(4))
        self._wrap_labels += [summary_label, source_label]
        controls = tk.Frame(self.window, bg=BG)
        controls.grid(row=4, column=0, sticky='ew', padx=self.px(14), pady=self.px(6))
        self.refresh_button = self._button(controls, '只读刷新', self.refresh)
        self.refresh_button.pack(side='left')
        self.logs_button = self._button(controls, '查看此实例日志', self._open_logs)
        self.logs_button.pack(side='left', padx=self.px(10))
        style = ttk.Style(self.window)
        style.configure('FuseDetails.TNotebook.Tab', font=self.body_font, padding=(self.px(10), self.px(6)))
        self.notebook = ttk.Notebook(self.window, style='FuseDetails.TNotebook')
        self.notebook.grid(row=5, column=0, sticky='nsew', padx=self.px(12), pady=self.px(10))
        self.window.grid_rowconfigure(5, weight=1)
        for title, attr in (('环境对比', 'comparison_text'), ('逐项检查', 'checks_text'), ('证据与说明', 'sources_text')):
            frame, text = self._text(self.notebook)
            self.notebook.add(frame, text=title)
            setattr(self, attr, text)
        self.refresh()
        self._refresh_after = self.window.after(self.refresh_interval_ms, self._auto_refresh)

    def refresh(self):
        return self._submit(self.data_loader)

    def _auto_refresh(self):
        self._refresh_after = None
        if not self._closed:
            # _submit refuses overlapping reads, including a hung old worker.
            self.refresh()
            self._refresh_after = self.window.after(self.refresh_interval_ms, self._auto_refresh)

    def _on_loading(self):
        self._render_error('读取中；旧快照已撤下，当前状态未确认。详情每5秒异步刷新，单次不重叠。')

    def _open_logs(self):
        self.log_windows = [item for item in self.log_windows if not item._closed]
        self.log_windows.append(LogsWindow(self.window.master, self.instance_id, log_loader=self.log_loader))

    def _render(self, data):
        summary = _mapping(data.get('summary'))
        age = data.get('source_age_seconds')
        self._evidence_fresh = type(age) in (int, float) and 0 <= age <= SNAPSHOT_MAX_AGE_SECONDS
        freshness = ('证据过期（超过15秒）' if type(age) in (int, float) else '证据年龄未确认')
        score, coverage = summary.get('score'), summary.get('coverage_percent')
        self.summary_var.set(
            f'本地检查通过分：{_display(score)}' + ('/100' if score is not None else '')
            + f'  ｜ 证据覆盖率：{_display(coverage)}' + ('%' if coverage is not None else '')
            + f'\n通过权重 {_display(summary.get("known_pass_weight"))} · 失败权重 {_display(summary.get("known_fail_weight"))}'
            + f' · 未确认权重 {_display(summary.get("unknown_weight"))}  ｜ {_display(summary.get("decision"))}'
            + '\n只展示后端评分，不重新计算；这不是平台风控评分或封号率。'
            + (f' 当前未确认：{freshness}，以上分值仅属后端旧快照。' if not self._evidence_fresh else ''))
        self.source_var.set(f'生成时间：{_display(data.get("generated_at"))}  ｜ 证据时间：{_display(data.get("source_time"))}'
                            f'  ｜ 证据年龄：{_display(data.get("source_age_seconds"))} 秒（本次快照）')
        self.source_label.configure(fg=MUTED if self._evidence_fresh else COLORS['fail'])
        self.status_var.set('只读快照 · 每5秒异步刷新（不重叠）· 绿=该项通过；红=不通过；黄=未确认。缺失证据不视为通过。')
        if not self._evidence_fresh:
            self.status_var.set(f'{freshness} · 当前状态未确认；撤下旧绿色，保留旧值只供排查；每5秒重读。')
        self.title_label.configure(text=f'{INSTANCE_NAMES[self.instance_id]} · 环境详情\n{_display(data.get("title"))}')
        self._replace(self.comparison_text, self._comparison(data))
        checks = [('逐项检查 · 权重、结果均来自后端；不重算\n\n', 'heading')]
        for item in _items(data.get('checks')):
            item = _mapping(item)
            status = _status(item.get('status'))
            if not self._evidence_fresh and status == 'pass':
                status = 'unknown'
            checks.extend([
                (f'[{STATUS_WORDS[status]}] {_display(item.get("label"))}  ｜ 权重 {_display(item.get("weight"))}\n', status),
                (f'检查ID：{_display(item.get("id"))}\n原因：{_display(item.get("detail"))}\n证据来源：{_display(item.get("source"))}\n\n', status),
            ])
        if not _items(data.get('checks')):
            checks.append(('逐项检查未确认：没有可展示的检查证据。\n', 'unknown'))
        self._replace(self.checks_text, checks)
        evidence = [('数据来源与边界\n\n', 'heading'),
                    ('仅展示后端白名单字段和脱敏日志；不读取账号文件、不显示原始配置、不允许修改或批准。\n\n', 'muted'),
                    (f'来源：\n{_display(data.get("sources"))}\n\n说明：\n{_display(data.get("notes"))}\n', 'muted')]
        self._replace(self.sources_text, evidence)

    def _comparison(self, data):
        chunks = [('原批准与当前环境对比\n\n', 'heading')]
        for field in _items(data.get('fields')):
            field = _mapping(field)
            status = _status(field.get('status'))
            if not self._evidence_fresh and status == 'pass':
                status = 'unknown'
            chunks.extend([
                (f'[{STATUS_WORDS[status]}] {_display(field.get("label"))}\n', status),
                (f'原批准：{_display(field.get("approved"))}\n当前：{_display(field.get("current"))}\n'
                 f'原因：{_display(field.get("detail"))}\n证据来源：{_display(field.get("source"))}\n\n', status),
            ])
        if not _items(data.get('fields')):
            chunks.append(('对比状态未确认：没有字段证据。\n\n', 'unknown'))
        approval = _mapping(data.get('approval'))
        chunks.append(('原批准完整名单（均为只读；不只显示第一个）\n\n', 'heading'))
        for key, label in (('primary_ips', '主出口IP（全部）'), ('allowed_ips', '允许出口IP完整名单'),
                           ('node', '原批准节点'), ('dns_exact', '原DNS精确名单（全部）'),
                           ('dns_networks', '原DNS CIDR名单（全部）'), ('approved_at', '批准时间'),
                           ('file_modified_at', '批准文件修改时间')):
            chunks.append((f'{label}：\n{_display(approval.get(key))}\n\n', 'muted'))
        current = _mapping(data.get('current'))
        chunks.append(('当前观测与检查时间\n\n', 'heading'))
        for key, label in (('exit_ips', '当前出口IP（全部）'), ('node', '当前节点'),
                           ('chains', '完整代理链'), ('resolvers', '当前DNS解析器完整名单'),
                           ('gate', '闸门'), ('guard_pid', '守护PID'), ('core_pid', '内核PID'),
                           ('checked_at', '检查时间'), ('network_at', '网络检查时间'),
                           ('dns_at', 'DNS检查时间'), ('errors', '读取错误或证据缺口')):
            chunks.append((f'{label}：\n{_display(current.get(key))}\n\n', 'unknown' if key == 'errors' else 'muted'))
        chunks.append(('IP归属缓存（仅供解释；不代表平台判断）\n\n', 'heading'))
        geo = _mapping(data.get('geo'))
        if not geo:
            chunks.append(('IP归属未确认：无缓存证据。\n', 'unknown'))
        for ip, raw in geo.items():
            item = _mapping(raw)
            chunks.append((f'{ip}\n', 'heading'))
            for key, label in (('country', '国家'), ('region', '地区'), ('city', '城市'), ('asn', 'ASN'),
                               ('as_name', 'ASN名称'), ('org', '组织'), ('fetched_at', '缓存获取时间')):
                chunks.append((f'{label}：{_display(item.get(key))}\n', 'muted'))
            chunks.append(('\n', 'muted'))
        return chunks

    def _render_error(self, message):
        self.status_var.set(message)
        self.summary_var.set('本地检查通过分：未确认；证据覆盖率：未确认。不是平台风险评分或封号率。')
        self.source_var.set('本次读取无有效快照；先前显示已撤下，数据时间 / 来源未确认。')
        for text in (self.comparison_text, self.checks_text, self.sources_text):
            self._replace(text, [(message + '\n', 'unknown')])


class LogsWindow(_ReadOnlyWindow):
    """Independent source-filtered logs with local text filtering and full detail."""
    def __init__(self, parent, instance_id, *, log_loader=None):
        super().__init__(parent, instance_id, '实例日志')
        self.log_loader = log_loader if log_loader is not None else _load_default_logs
        self._data = None
        self.category = 'all'
        controls = tk.Frame(self.window, bg=BG)
        controls.grid(row=2, column=0, sticky='ew', padx=self.px(14), pady=self.px(5))
        tk.Label(controls, text='日志来源', font=self.body_font, bg=BG, fg=INK).pack(side='left')
        self.category_var = tk.StringVar(value=CATEGORIES['all'])
        self.category_combo = ttk.Combobox(controls, textvariable=self.category_var, values=list(CATEGORIES.values()),
                                           state='readonly', font=self.body_font, width=11)
        self.category_combo.pack(side='left', padx=self.px(8))
        self.category_combo.bind('<<ComboboxSelected>>', self._category_selected)
        tk.Label(controls, text='最近条数', font=self.body_font, bg=BG, fg=INK).pack(side='left')
        self.limit_var = tk.StringVar(value='500')
        self.limit_combo = ttk.Combobox(controls, textvariable=self.limit_var, values=('100', '500', '1000', '2000'),
                                        state='readonly', font=self.body_font, width=5)
        self.limit_combo.pack(side='left', padx=self.px(8))
        self.limit_combo.bind('<<ComboboxSelected>>', lambda event: self.refresh())
        self.refresh_button = self._button(controls, '只读刷新', self.refresh)
        self.refresh_button.pack(side='left')
        search = tk.Frame(self.window, bg=BG)
        search.grid(row=3, column=0, sticky='ew', padx=self.px(14), pady=self.px(5))
        search.grid_columnconfigure(1, weight=1)
        tk.Label(search, text='本地文本筛选', font=self.body_font, bg=BG, fg=INK).grid(row=0, column=0)
        self.search_var = tk.StringVar(value='')
        self.search_entry = tk.Entry(search, textvariable=self.search_var, font=self.body_font)
        self.search_entry.grid(row=0, column=1, sticky='ew', padx=self.px(10))
        self.search_var.trace_add('write', self._filter_changed)
        self.scope_var = tk.StringVar(value='范围 / 总匹配 / 截断：未确认；默认最近500条，不是历史全量。')
        scope_label = tk.Label(self.window, textvariable=self.scope_var, bg=BG, fg=MUTED,
                               font=self.body_font, justify='left', anchor='w')
        scope_label.grid(row=4, column=0, sticky='ew', padx=self.px(14), pady=self.px(6))
        self._wrap_labels.append(scope_label)
        frame, self.events_text = self._text(self.window)
        frame.grid(row=5, column=0, sticky='nsew', padx=self.px(12), pady=self.px(10))
        self.window.grid_rowconfigure(5, weight=1)
        self.refresh()

    def _category_selected(self, event=None):
        category = next((key for key, label in CATEGORIES.items() if label == self.category_var.get()), None)
        self.set_category(category)

    def set_category(self, category):
        self._assert_tk_thread()
        if category not in CATEGORIES:
            raise ValueError('未知日志类别')
        self.category = category
        self.category_var.set(CATEGORIES[category])
        if self.loading:
            # Invalidate the older result. The new read is still independent and
            # no worker is cancelled through unsafe Tk or process operations.
            self._generation += 1
            self.loading = False
        self.refresh()

    def refresh(self):
        try:
            limit = int(self.limit_var.get())
        except ValueError:
            limit = 500
        if limit not in (100, 500, 1000, 2000):
            limit = 500
        self.limit_var.set(str(limit))
        return self._submit(self.log_loader, limit=limit, category=self.category)

    def _on_loading(self):
        self._render_error('日志读取中；当前返回片段未确认，先前片段已撤下。')

    def _render(self, data):
        self._data = data
        self.title_label.configure(text=f'{INSTANCE_NAMES[self.instance_id]} · 实例日志\n{_display(data.get("title"))}')
        self.status_var.set('只读日志 · 后端白名单脱敏内容；颜色只是日志分类提示，不是实例健康结论。')
        self._render_events()

    def _filter_changed(self, *_args):
        self._assert_tk_thread()
        if not self._closed and self._data is not None:
            self._render_events()

    def _render_events(self):
        data = self._data
        query = self.search_var.get().casefold().strip()
        events = [_mapping(event) for event in _items(data.get('events'))]
        filtered = [event for event in events if not query or query in '\n'.join(
            _display(event.get(key)) for key in ('at', 'kind', 'summary', 'source', 'detail')).casefold()]
        truncated = data.get('truncated')
        truncation = '已截断 / 仅最近片段' if truncated is True else ('后端声明未截断（仍限所示范围）' if truncated is False else '截断情况未确认')
        scope = _display(data.get('scope'))
        scope_preview = scope if len(scope) <= 70 else scope[:70] + '…（完整范围见下方）'
        self.scope_var.set(f'范围：{scope_preview}\n'
                           f'后端总匹配：{_display(data.get("total_matches"))} ｜ 最近上限：{_display(data.get("limit"))}'
                           f' ｜ 本地显示：{len(filtered)} / {len(events)} ｜ {truncation}；不等于历史全量。\n'
                           f'数据生成：{_display(data.get("generated_at"))} ｜ 类别：{CATEGORIES[self.category]}')
        # Verbose metadata is scrollable; it cannot grow a fixed Label until
        # the actual event viewport disappears at a small window size.
        chunks = [('日志范围与读取证据（完整）\n', 'heading'),
                  (f'完整范围：{scope}\n来源：\n{_display(data.get("sources"))}\n', 'muted'),
                  (f'读取错误 / 缺口：\n{_display(data.get("errors"))}\n\n', 'unknown')]
        for event in filtered:
            status = LOG_COLORS.get(event.get('color'), 'unknown')
            kind = CATEGORIES.get(event.get('kind'), _display(event.get('kind')))
            chunks.extend([
                (f'{_display(event.get("at"))}  ｜ {kind}\n', 'heading'),
                (f'{_display(event.get("summary"))}\n', status),
                (f'详细内容：\n{_display(event.get("detail"))}\n', status),
                (f'来源：{_display(event.get("source"))}\n\n', 'muted'),
            ])
        if not filtered:
            chunks.append(('无匹配日志（仅本次返回片段内筛选；不表示整个历史没有记录）。\n', 'unknown'))
        self._replace(self.events_text, chunks)

    def _render_error(self, message):
        self._data = None
        self.status_var.set(message)
        self.scope_var.set('本次日志读取失败；范围 / 总匹配 / 截断情况未确认，先前片段已撤下。')
        self._replace(self.events_text, [(message + '\n', 'unknown')])


def open_details(parent, instance_id):
    """Production entry: explicitly open a read-only, asynchronously loaded view."""
    _validate_id(instance_id)
    return DetailsWindow(parent, instance_id)


def open_logs(parent, instance_id):
    """Production entry: explicitly open independent source-filtered instance logs."""
    _validate_id(instance_id)
    return LogsWindow(parent, instance_id)
