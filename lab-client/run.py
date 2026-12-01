#!/usr/bin/env python3
import argparse
import shutil
import subprocess
import sys
import time
import urllib.request

SERVER = '10.36.16.153'
URL = 'http://' + SERVER
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def download(path, expected=None):
    request = urllib.request.Request(URL + path, headers={
        'Connection': 'close', 'Accept-Encoding': 'identity'})
    total = 0
    with opener.open(request, timeout=3) as response:
        if response.status != 200:
            raise RuntimeError('Expected HTTP 200, got ' + str(response.status))
        deadline = time.monotonic() + 30
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError('Transfer exceeded 30 seconds')
            block = response.read(65536)
            if not block:
                break
            total += len(block)
            if total > 4 * 1048576:
                raise RuntimeError('Safety limit: response exceeds 4 MiB')
    if expected is not None and total != expected:
        raise RuntimeError('Unexpected body size: ' + str(total))
    return total


def main():
    parser = argparse.ArgumentParser(description='Bounded lab tests for 10.36.16.153 only')
    parser.add_argument('scenario', choices=['ports', 'connections', 'volume'])
    args = parser.parse_args()
    print('Target:', SERVER, '| Scenario:', args.scenario, flush=True)
    if args.scenario == 'ports':
        nmap = shutil.which('nmap')
        if not nmap:
            raise RuntimeError('Install Nmap and add it to PATH first')
        subprocess.run([nmap, '-sT', '-Pn', '-n', '-p', '1-20',
                        '--max-rate', '20', '--max-retries', '1',
                        '--host-timeout', '30s', SERVER], check=True, timeout=40)
        print('Scan finished. Check Nmap output and IDS logs; exit status alone is not proof of detection.')
    elif args.scenario == 'connections':
        start = time.monotonic()
        for i in range(30):
            download('/')
            print('HTTP connection:', i + 1, '/ 30', flush=True)
            if i < 29:
                time.sleep(0.1)
        elapsed = time.monotonic() - start
        print('Elapsed seconds:', round(elapsed, 3))
        if elapsed > 10:
            print('WARNING: entire series exceeded 10 s; inspect timestamps before expecting a warning.')
    else:
        total = download('/zeek-volume-test.bin', expected=2097152)
        print('Downloaded body bytes:', total, '(discarded; no client file created)')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as error:
        print('ERROR:', error, file=sys.stderr)
        sys.exit(1)
