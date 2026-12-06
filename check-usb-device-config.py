#!/usr/bin/env python3
"""Check that a prelinked Sheng macOS kernel selects its native USB mux configuration."""

import argparse
import mmap
from pathlib import Path
import plistlib
import struct


def verify(kernel, metadata_only):
    magic, cpu, _, filetype, commands, _, _, _ = struct.unpack_from('<8I', kernel)
    if (magic, cpu, filetype) != (0xfeedfacf, 0x100000c, 12):
        raise ValueError('expected an arm64 Mach-O fileset')
    pos = 32
    for _ in range(commands):
        command, length = struct.unpack_from('<2I', kernel, pos)
        if length < 8 or pos + length > len(kernel):
            raise ValueError('invalid Mach-O load command')
        if command == 0x19 and kernel[pos + 8:pos + 24].rstrip(b'\0') == b'__PRELINK_INFO':
            offset, size = struct.unpack_from('<2Q', kernel, pos + 40)
            info = plistlib.loads(kernel[offset:offset + size].rstrip(b'\0'))
            break
        pos += length
    else:
        raise ValueError('kernel is missing prelinked personality metadata')

    kexts = {entry.get('CFBundleIdentifier'): entry for entry in info['_PrelinkInfoDictionary']}
    family = kexts['com.apple.iokit.IOUSBDeviceFamily']['IOKitPersonalities']
    config = family['Configuration-standardBringup']
    if (config['IOClass'] != 'IOUSBDeviceConfigurator'
            or config['IOProviderClass'] != 'IOUSBDeviceController'
            or config['IOPropertyMatch'] != {'ConfigurationType': 'standardBringup'}
            or config['DeviceDescription']['ConfigurationDescriptors'][0]['Interfaces'] != ['AppleUSBMux']):
        raise ValueError('unexpected standardBringup personality')

    mux = kexts['com.apple.driver.AppleUSBDeviceMux']['IOKitPersonalities']['Apple USB Device Multiplexor']
    if (mux['IOClass'] != 'AppleUSBDeviceMux' or mux['IOProviderClass'] != 'IOUSBDeviceInterface'
            or mux['IOPropertyMatch'] != {'USBDeviceFunction': 'AppleUSBMux'}):
        raise ValueError('kernel has no matching AppleUSBMux function personality')
    if 'com.apple.driver.AppleUSBXDCI' not in kexts:
        raise ValueError('prelinked device controller is missing')
    print('PASS: standardBringup matches IOUSBDeviceConfigurator and its AppleUSBMux interface')

    if not metadata_only:
        if kernel.find(b'standardBringup\0', 0, offset) < 0 or kernel.find(b'standardMuxOnly\0', 0, offset) >= 0:
            raise ValueError('macOS kernel is missing the standardBringup provider value or still carries standardMuxOnly')
        print('PASS: macOS kernel contains the selected provider value')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('--metadata-only', action='store_true', help='inspect the native personality in a baseline kernel')
    args = parser.parse_args()
    with args.kernel.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as kernel:
        verify(kernel, args.metadata_only)
