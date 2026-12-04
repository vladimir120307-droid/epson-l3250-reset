"""Проверка epson-reset.ps1 на программном эмуляторе принтера.

Эмулятор отвечает по SNMP на 127.0.0.1, настоящий принтер не нужен.
Запуск из папки репозитория (нужны Windows и Python 3):

    python tests\\mock_test.py
    python tests\\mock_test.py --screenshot docs\\screenshot.png
"""
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PORT = 16100
SILENT_PORT = 16199
SERIAL = b'X8HW012345'
CTRL = (1, 3, 6, 1, 4, 1, 1248, 1, 2, 2, 44, 1, 1, 2, 1)
MODEL = (1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1)
STATUS = (1, 3, 6, 1, 4, 1, 1248, 1, 2, 2, 1, 1, 1, 4, 1)
SERIAL_OID = (1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1)
PLAN = {0x30: 0, 0x31: 0, 0x2F: 0, 0x34: 0, 0x35: 0, 0x36: 0x5E, 0x32: 0, 0x33: 0,
        0x37: 0x5E, 0x1C: 0, 0xFC: 0, 0xFD: 0, 0xFE: 0, 0xFF: 0x5E}
TOUCHED = set(PLAN) | {0x100}


class Printer:
    def __init__(self):
        self.reset()

    def reset(self, locked=False, serial_in_status=True, status_command=True):
        self.locked = locked
        self.serial_in_status = serial_in_status
        self.status_command = status_command
        self.memory = {address: 0 for address in range(0x800)}
        self.memory.update({0x30: 0xCA, 0x31: 0x18, 0x32: 0x55, 0x33: 0x0D, 0xFC: 0x14, 0xFD: 0x05,
                            0x100: 0x05, 0x1C: 0x07, 0x34: 0x11, 0x35: 0x22})
        self.original = dict(self.memory)
        self.overflow = True
        self.writes = []
        self.errors = []

    def status_block(self):
        items = bytes([0x01, 1, 0 if self.overflow else 4])
        if self.overflow:
            items += bytes([0x02, 1, 0x10])
        if self.serial_in_status:
            items += bytes([0x40, len(SERIAL)]) + SERIAL
        items += bytes([0x37, 3, 2, 2 if self.overflow else 0, 0])
        return b'\x00@BDC ST2\r\n' + struct.pack('<H', len(items)) + items

    def answer(self, oid):
        """Значение для OID или None, если такого у принтера нет."""
        if oid == MODEL:
            return b'EPSON L3250 Series'
        if oid == STATUS:
            return self.status_block()
        if oid == SERIAL_OID:
            return SERIAL
        assert oid[:len(CTRL)] == CTRL, 'unknown OID %r' % (oid,)
        data = bytes(oid[len(CTRL):])
        command, payload = data[:2], data[4:]
        assert data[2] | data[3] << 8 == len(payload), 'wrong length field'
        if command == b'st':
            return self.status_block() if self.status_command else None
        if command == b'rw':
            if payload == b'\x01\x00' + hashlib.sha1(SERIAL).digest():
                self.overflow = False
                return b'rw:01:OK;\x0c'
            return b'rw:01:NA;\x0c'
        assert command == b'||', 'unknown command %r' % command
        if self.locked:
            return b'||:41:NA;\x0c'
        assert payload[:2] == bytes([74, 54]), 'wrong read key'
        operation, address = payload[2], payload[5] | payload[6] << 8
        if operation == 65:
            assert payload[3:5] == bytes([190, 160]) and len(payload) == 7, 'bad read frame'
            return b'\x00@BDC PS\r\nEE:%04X%02X;\x0c' % (address, self.memory[address])
        assert operation == 66 and payload[3:5] == bytes([189, 33]), 'bad write frame'
        assert len(payload) == 16 and payload[8:] == b'Nbsjcbzb', 'wrong write key'
        self.memory[address] = payload[7]
        self.writes.append((address, payload[7]))
        return b'||:42:OK;\x0c'


def read_tlv(data, position):
    tag, length, start = data[position], data[position + 1], position + 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[start:start + count], 'big')
        start += count
    return tag, start, start + length


def tlv(tag, content):
    size = len(content)
    if size < 128:
        head = bytes([tag, size])
    elif size < 256:
        head = bytes([tag, 0x81, size])
    else:
        head = bytes([tag, 0x82, size >> 8, size & 0xFF])
    return head + content


def decode_oid(data):
    arcs, value = [data[0] // 40, data[0] % 40], 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    return tuple(arcs)


def reply_to(printer, packet):
    tag, start, end = read_tlv(packet, 0)
    assert tag == 0x30 and end == len(packet), 'broken packet'
    _, a, version_end = read_tlv(packet, start)
    assert packet[a:version_end] == b'\x00', 'not SNMP v1'
    _, a, community_end = read_tlv(packet, version_end)
    assert packet[a:community_end] == b'public', 'wrong community'
    tag, start, end = read_tlv(packet, community_end)
    assert tag == 0xA0 and end == len(packet), 'not a GET request'
    _, a, id_end = read_tlv(packet, start)
    request_id = packet[a:id_end]
    _, _, status_end = read_tlv(packet, id_end)
    _, _, index_end = read_tlv(packet, status_end)
    _, list_start, _ = read_tlv(packet, index_end)
    _, bind_start, _ = read_tlv(packet, list_start)
    tag, a, oid_end = read_tlv(packet, bind_start)
    assert tag == 0x06, 'no OID'
    oid = packet[a:oid_end]
    value = printer.answer(decode_oid(oid))
    error = b'\x02' if value is None else b'\x00'
    bound = tlv(0x05, b'') if value is None else tlv(0x04, value)
    body = (tlv(0x02, request_id) + tlv(0x02, error) + tlv(0x02, b'\x00')
            + tlv(0x30, tlv(0x30, tlv(0x06, oid) + bound)))
    return tlv(0x30, tlv(0x02, b'\x00') + tlv(0x04, b'public') + tlv(0xA2, body))


def serve(printer, sock):
    while True:
        try:
            packet, sender = sock.recvfrom(4096)
        except ConnectionResetError:
            continue
        except OSError:
            return
        try:
            sock.sendto(reply_to(printer, packet), sender)
        except Exception as problem:
            printer.errors.append(repr(problem))


def powershell(script, *args, stdin=''):
    done = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script, *args],
                          input=stdin.encode(), capture_output=True, timeout=180)
    raw = done.stdout + done.stderr
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        text = raw.decode('cp866', 'replace')
    return done.returncode, text


def main():
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    screenshot = None
    if '--screenshot' in sys.argv:
        screenshot = os.path.abspath(sys.argv[sys.argv.index('--screenshot') + 1])

    work = tempfile.mkdtemp(prefix='epson-test-')
    tool = os.path.join(work, 'epson-reset.ps1')
    shutil.copy(os.path.join(ROOT, 'epson-reset.ps1'), tool)
    window_script = os.path.join(HERE, 'gui_test.ps1')

    printer = Printer()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', PORT))
    threading.Thread(target=serve, args=(printer, sock), daemon=True).start()

    failed = []

    def check(name, passed, output):
        print(('ok    ' if passed else 'FAIL  ') + name, flush=True)
        if not passed:
            failed.append(name)
            print(output)
            if printer.errors:
                print('emulator rejected:', printer.errors[:3])

    def console(*args, **kwargs):
        return powershell(tool, '-Port', str(PORT), *args, **kwargs)

    def window(*args, port=PORT):
        return powershell(window_script, '-ToolPath', tool, '-Port', str(port), *args)

    address = ('-Ip', '127.0.0.1')

    code, out = console(*address, '-Action', 'status')
    check('console: status with open memory',
          code == 0 and SERIAL.decode() in out and '100 %' in out and 'переполнен' in out and not printer.writes, out)

    code, out = console(*address, '-Action', 'temp')
    check('console: temporary reset', code == 0 and 'принял' in out and not printer.overflow and not printer.writes, out)

    printer.reset()
    code, out = console(*address, '-Action', 'full', '-Yes')
    expected = dict(printer.original)
    expected.update(PLAN)
    expected[0x100] = 0x04
    check('console: permanent reset writes exactly the planned bytes',
          code == 0 and printer.memory == expected and {a for a, _ in printer.writes} == TOUCHED, out)

    code, out = console(*address, '-Action', 'restore', '-Yes')
    check('console: restore brings the original memory back', code == 0 and printer.memory == printer.original, out)

    printer.reset()
    code, out = console(*address, '-Action', 'full', stdin='no\r\n')
    check('console: permanent reset without confirmation writes nothing', not printer.writes, out)

    code, out = console(*address, '-Action', 'full', stdin='da\r\n')
    check('console: typed confirmation is accepted', printer.memory[0x36] == 0x5E, out)

    printer.reset(locked=True)
    code, out = console(*address, '-Action', 'status')
    check('console: locked memory is reported', code == 0 and 'закрыта' in out, out)

    code, out = console(*address, '-Action', 'full', '-Yes')
    check('console: permanent reset refused when memory is locked', code == 1 and not printer.writes, out)

    code, out = console(*address, '-Action', 'temp')
    check('console: temporary reset with locked memory', code == 0 and not printer.overflow, out)

    printer.reset(locked=True, serial_in_status=False, status_command=False)
    code, out = console(*address, '-Action', 'temp')
    check('console: fallback addresses for status and serial number', code == 0 and not printer.overflow, out)

    code, out = console(*address, '-Action', 'menu', stdin='1\r\n0\r\n')
    check('console: menu', code == 0 and '4 - ' in out, out)

    code, out = console('-Action', 'status', stdin='127.0.0.1\r\n')
    check('console: network search, then address typed by hand', code == 0 and SERIAL.decode() in out, out)

    printer.reset(locked=True)
    code, out = window('-Steps', 'Temp')
    start, _, after = out.partition('== Temp')
    check('window: full pad shown, permanent reset disabled when memory is locked',
          code == 0 and 'header: Памперс переполнен' in start and 'Temp enabled: True' in start
          and 'Full enabled: False' in start, out)
    check('window: temporary reset button',
          'header: Ошибок нет' in after and not printer.overflow and not printer.writes, out)

    printer.reset()
    code, out = window('-Steps', 'Full,Restore')
    check('window: permanent reset and restore buttons',
          code == 0 and {a for a, _ in printer.writes} == TOUCHED and printer.memory == printer.original, out)

    code, out = window(port=SILENT_PORT)
    check('window: no printer answers',
          code == 0 and 'header: Принтер не подключён' in out and 'Temp enabled: False' in out, out)

    if screenshot:
        printer.reset(locked=True)
        os.makedirs(os.path.dirname(screenshot), exist_ok=True)
        code, out = window('-Screenshot', screenshot)
        check('window: screenshot saved', code == 0 and os.path.exists(screenshot), out)

    sock.close()
    shutil.rmtree(work, ignore_errors=True)
    print()
    print('FAILED: %s' % ', '.join(failed) if failed else 'all checks passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
