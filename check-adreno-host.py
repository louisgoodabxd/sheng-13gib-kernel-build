"""Run the upstream Adreno VM, cache-maintenance and submission fixtures."""
from pathlib import Path
import subprocess
import sys
import tempfile


def check(tree):
    driver = tree / 'drivers/Adreno740'
    smmu = tree / 'kits/ArmSmmu4K'
    pm4 = tree / 'kits/AdrenoPM4'
    with tempfile.TemporaryDirectory(prefix='sheng-adreno-host-') as directory:
        work = Path(directory)
        includes = work / 'include'
        for header in ('IOKit/IOTypes.h', 'IOKit/IOReturn.h', 'IOKit/IOBufferMemoryDescriptor.h',
                       'IOKit/IOLib.h', 'kern/task.h'):
            target = includes / header
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_text('#include "XnuMemoryFixture.h"\n')

        flags = ['-O1', '-g', '-fsanitize=address,undefined', '-fno-sanitize-recover=all']
        c_sources = [smmu / (name + '.c') for name in (
            'ArmSmmu4KContext', 'ArmSmmu4KProgram', 'ArmSmmu4KLive', 'ArmSmmu4KStreams', 'ArmSmmu4KMmio'
        )]
        c_sources.append(pm4 / 'AdrenoPM4.c')
        objects = []
        for source in c_sources:
            obj = work / (source.stem + '.o')
            subprocess.run(['xcrun', 'clang', '-std=c11', *flags, '-c', source, '-o', obj], check=True)
            objects.append(obj)

        cxx = ['xcrun', 'clang++', '-std=c++23', *flags, '-I', includes,
               '-I', driver / 'tests', '-I', driver, '-I', smmu, '-I', pm4]
        common = [driver / (name + '.cpp') for name in (
            'NativeAdrenoMemory', 'NativeAdrenoSmmuMemory', 'NativeAdrenoVm'
        )]
        common.append(driver / 'tests/HostKernelHooks.cpp')
        submit = [driver / (name + '.cpp') for name in (
            'NativeAdrenoRing', 'NativeAdrenoPreempt', 'NativeAdrenoSubmit'
        )]
        for name in ('vm', 'maintenance', 'submit'):
            binary = work / name
            print(f'Adreno740 host fixture: {name}', flush=True)
            sources = common + (submit if name == 'submit' else [])
            subprocess.run([*cxx, *sources, driver / 'tests' / f'test_{name}.cpp',
                            *objects, '-o', binary], check=True)
            subprocess.run([binary], check=True, timeout=90)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: check-adreno-host.py RESOLVED_TREE')
    check(Path(sys.argv[1]).resolve())
