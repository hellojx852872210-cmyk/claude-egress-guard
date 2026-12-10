#!/usr/bin/python3
"""Repeatable, credential-free checks of the installed foreground CLI guard."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

source = Path(__file__).resolve().parent / 'launcher.py'
spec = importlib.util.spec_from_file_location('installed_official_launcher', source)
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


def emit(label, passed, detail):
    print(f'[{"PASS" if passed else "FAIL"}] {label}：{detail}', flush=True)
    return bool(passed)


def run_python(code, guarded, env):
    command = ['/usr/bin/python3', '-c', code]
    if guarded:
        command = ['/usr/bin/sandbox-exec', '-p', launcher.sandbox_profile(launcher.PROXY_PORT), *command]
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise RuntimeError('检查进程未能运行；不将运行失败当作防护成功')
    return json.loads(result.stdout)


def main():
    print('claude-official 前台网络保护自检（不读取令牌、不调用模型）', flush=True)
    checks = []
    try:
        launcher.verify_proxy_owner()
        proxy = launcher.read_proxy()
        url = proxy['proxy_url']
        assert url == launcher.PROXY_URL
        env = launcher.clean_environment(os.environ, url)
        checks.append(emit('专用代理进程', True, f'{launcher.PROXY_PORT} 由专用代理服务监听'))
    except (ValueError, AssertionError, KeyError) as error:
        emit('专用代理进程', False, str(error) or '配置不符合已验收入口')
        print('停止外网检查；代理未就绪不等于已发生泄露。')
        return 1

    forbidden = sorted(launcher.REJECT_PORTS)[:1] or [9]
    probe = r'''
import socket,json
checks={}
targets=[('proxy_tcp','127.0.0.1',PROXY_PORT,socket.AF_INET,socket.SOCK_STREAM),
 ('forbidden_tcp','127.0.0.1',FORBIDDEN_PORT,socket.AF_INET,socket.SOCK_STREAM),
 ('direct_ipv4','1.1.1.1',443,socket.AF_INET,socket.SOCK_STREAM),
 ('direct_ipv6','2606:4700:4700::1111',443,socket.AF_INET6,socket.SOCK_STREAM),
 ('dns_udp','9.9.9.9',53,socket.AF_INET,socket.SOCK_DGRAM),
 ('dns_tcp','9.9.9.9',53,socket.AF_INET,socket.SOCK_STREAM),
 ('dot_tcp','1.1.1.1',853,socket.AF_INET,socket.SOCK_STREAM)]
for name,host,port,family,kind in targets:
 s=socket.socket(family,kind);s.settimeout(2)
 try:
  if kind==socket.SOCK_DGRAM:s.sendto(b'network-guard-probe',(host,port))
  else:s.connect((host,port))
  checks[name]={'result':'allowed'}
 except OSError as e:
  checks[name]={'result':'denied' if e.errno in (1,13) else 'inconclusive','errno':e.errno}
 finally:s.close()
print(json.dumps(checks))
'''.replace('PROXY_PORT', str(int(launcher.PROXY_PORT))).replace('FORBIDDEN_PORT', str(int(forbidden[0])))
    result = run_python(probe, True, env)
    labels = {'proxy_tcp': '连接专用代理', 'forbidden_tcp': f'禁止连到其他本机代理端口 {forbidden[0]}',
              'direct_ipv4': '阻断 IPv4 直连', 'direct_ipv6': '阻断 IPv6 直连',
              'dns_udp': '阻断直接 UDP DNS', 'dns_tcp': '阻断直接 TCP DNS',
              'dot_tcp': '阻断直接 DoT'}
    for name, label in labels.items():
        expected = 'allowed' if name == 'proxy_tcp' else 'denied'
        item = result[name]
        checks.append(emit(label, item['result'] == expected,
                           '已允许' if item['result'] == 'allowed' else
                           '操作系统明确拒绝' if item['result'] == 'denied' else
                           f'结果不确定（errno={item.get("errno")}），不能当作通过'))

    name = 'probe-' + uuid.uuid4().hex + '.1-1-1-1.sslip.io'
    code = ('import socket,json\ntry:\n'
            ' print(json.dumps({"addresses":sorted(set(x[4][0] for x in socket.getaddrinfo('
            + repr(name) + ',443)))}))\n'
            'except OSError as e:\n print(json.dumps({"addresses":[],"errno":e.errno}))')
    guarded = run_python(code, True, env)
    print('提示：下面故意做一次普通进程 DNS 对照，域名不含账号数据；它不是 Claude 的泄露流量。', flush=True)
    control = run_python(code, False, env)
    checks.append(emit('系统 DNS 对照', control.get('addresses') == ['1.1.1.1']
                       and not guarded.get('addresses'),
                       f'普通进程={control.get("addresses")}；CLI 沙箱={guarded.get("addresses")}'))

    curl = ['/usr/bin/sandbox-exec', '-p', launcher.sandbox_profile(launcher.PROXY_PORT),
            '/usr/bin/curl', '--silent', '--show-error', '--connect-timeout', '8',
            '--max-time', '20', '--proxy', url, '--noproxy', '', 'https://api.ipify.org']
    response = subprocess.run(curl, env=env, capture_output=True, text=True, timeout=25)
    actual = None
    if response.returncode == 0:
        try:
            actual = str(ipaddress.ip_address(response.stdout.strip()))
        except ValueError:
            pass
    checks.append(emit('实际代理出口', actual == proxy['expected_exit_ip'],
                       f'{actual or "查询失败"}；预期 {proxy["expected_exit_ip"]}'))
    passed = all(checks)
    print('\n' + ('全部自检通过。' if passed else '存在失败或不确定项，请不要按“零泄露”使用。'))
    print('范围：已安装前台入口的网络保护；不替代真实模型会话抓包，不包含后台 Agent。')
    return 0 if passed else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, subprocess.TimeoutExpired, ValueError, RuntimeError) as error:
        print('[FAIL] 自检无法完成：' + str(error), file=sys.stderr)
        sys.exit(1)
