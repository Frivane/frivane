"""Public nonbooted fixtures projected from the private test source."""
import copy

import gzip

import hashlib

import io

import json

import os

from pathlib import Path

import signal

import stat

import struct

import subprocess

import sys

import tempfile

import time

from types import SimpleNamespace

import unittest

from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))

import aegis_initrd_policy as p

REG=stat.S_IFREG|0o644

LINK=stat.S_IFLNK|0o777

def pin_classic_machine(case, machine='aarch64'):
    """Select one reviewed classic profile by kernel architecture.

    Since the separate amd64 profile exists, the host machine chooses the
    classic tables. The arm64 controls keep their unchanged bodies and run the
    arm64 profile on every CI host, as they implicitly did before.
    """
    actual=os.uname()
    fixed=SimpleNamespace(**{field:getattr(actual,field) for field in
        ('sysname','nodename','release','version')},machine=machine)
    patch=mock.patch.object(os,'uname',return_value=fixed)
    patch.start();case.addCleanup(patch.stop)

def cpio(entries):
    out=bytearray()
    for i,(name,raw,mode) in enumerate(entries+[('TRAILER!!!',b'',REG)]):
        name=name.encode()+b'\0';fields=[i+1,mode,0,0,1,0,len(raw),0,0,0,0,len(name),0]
        out+=b'070701'+b''.join(f'{x:08x}'.encode() for x in fields)+name
        out+=b'\0'*(-len(out)%4);out+=raw;out+=b'\0'*(-len(out)%4)
    return bytes(out)

class Transactions(unittest.TestCase):
    def setUp(self):
        import contextlib,os
        self.os=os;self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.boot=self.root/'boot';self.boot.mkdir()
        self.paths={name:self.root/path.relative_to('/') for name,path in
            ((n,getattr(p,n)) for n in ('BACKUP','MANIFEST','DROPIN','GATE','HOOK','PREHOOK','GRUB_REFUSAL','POLICY_LIB'))}
        self.kernels=('fixture-a','fixture-b')
        self.modules={'systemd','dracut-systemd','base','rootfs-block','initqueue'}
        self.original=cpio([('usr/lib/dracut/modules.txt',(' '.join(sorted(self.modules|{'network'}))).encode(),REG)])
        for k in self.kernels:
            (self.boot/('vmlinuz-'+k)).write_bytes(b'fixture kernel, never executed')
            image=self.boot/('initrd.img-'+k);image.write_bytes(self.original);image.chmod(0o600)
        self.counter=0
        def mapped(path):
            path=Path(path)
            return path if path.is_relative_to(self.root) or not path.is_absolute() else self.root/path.relative_to('/')
        def atomic(path,raw,mode):
            path=mapped(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(mode)
        def build(kernel,*,nonce):
            self.counter+=1;path=self.boot/('.candidate-'+str(self.counter))
            atomic(path,cpio([('usr/lib/dracut/modules.txt',' '.join(sorted(self.modules|{'aegis-initrd-gate'})).encode(),REG),('etc/aegis-initrd-id',nonce.encode()+b'\n',REG)]),0o600)
            return path
        def proof(kernel,image,*,nonce=None,**_):
            entries=p.archive_entries(image)
            marker=entries['etc/aegis-initrd-id']['data'].decode().strip()
            if nonce is not None:self.assertEqual(marker,nonce)
            return {'build_nonce':marker,'modules':sorted(self.modules|{'aegis-initrd-gate'}),'initrd_sha256':p.sha_file(image),'archive_projection_sha256':'c'*64}
        def command(*argv,**_):
            if argv[0]=='dpkg-query':return p.REVIEWED_DRACUT.encode()
            if argv[0]=='nice':atomic(argv[-1],self.original,0o600)
            return b''
        stack=contextlib.ExitStack();self.addCleanup(stack.close)
        import aegis_initrd_classic as classic
        stack.enter_context(mock.patch.object(classic, 'BOOT', self.boot))
        stack.enter_context(mock.patch.object(classic, 'INVERSE_TOKEN', None))
        for name,value in self.paths.items():stack.enter_context(mock.patch.object(p,name,value))
        for name,value in {'Path':mapped,'atomic':atomic,'trusted_read':lambda path,*_:mapped(path).read_bytes(),
            'detect_local_root':lambda **_:{'class':'local_provable'},'command':command,'current_boot':lambda:'boot-a',
            'boot_snapshot':lambda:{'administrator-policy':'d'*64},'build_candidate':build,
            'verify_profile':proof,'read_config':lambda path:' '.join('initrd.img-'+k for k in self.kernels)}.items():
            stack.enter_context(mock.patch.object(p,name,value))

    def manifest(self):return json.loads(self.paths['MANIFEST'].read_bytes())

    def test_apply_requires_reboot_and_preserves_private_originals(self):
        p.apply(opt_in=True)
        value=self.manifest();self.assertEqual(value['phase'],'awaiting_reboot')
        self.assertEqual(value['applied_boot_id'],'boot-a')
        self.assertEqual(set(value['images']),set(self.kernels))
        for k in self.kernels:
            backup=Path(value['backups'][k]['path'])
            self.assertEqual(backup.read_bytes(),self.original)
            self.assertEqual(backup.stat().st_mode&0o777,0o600)
            self.assertFalse(backup.is_relative_to(self.boot))


class ClassicTransactions(unittest.TestCase):
    def setUp(self):
        import aegis_initrd_classic as classic
        pin_classic_machine(self)
        self.c=classic;self.tx=Transactions('test_apply_requires_reboot_and_preserves_private_originals')
        self.tx.setUp();self.addCleanup(self.tx.doCleanups);t=self.tx
        self.stack=__import__('contextlib').ExitStack();self.addCleanup(self.stack.close)
        for name,path in (('BOOT',t.boot),('CONFIG_ROOT',t.root/'etc/initramfs-tools'),
                ('BUILD_HOOK',t.root/'etc/initramfs-tools/hooks/zz-aegis-classic-network-policy'),
                ('SOURCE_STAMP',t.root/'var/lib/aegis-install/initrd-classic-source.json')):
            self.stack.enter_context(mock.patch.object(classic,name,path,create=True))
        self.helpers=self.stack.enter_context(mock.patch.object(classic,'ensure_helpers',return_value=None,create=True))
        # This journal fixture deliberately replaces the real vendor builder.
        self.stack.enter_context(mock.patch.object(classic,'verify_build_sources',return_value={}))
        self.stack.enter_context(mock.patch.object(classic,'overlay_snapshot',return_value={}))
        self.inputs=self.stack.enter_context(mock.patch.object(classic,'build_input_snapshot',return_value={}))
        self.quiet=self.stack.enter_context(mock.patch.object(p,'_cloud_preparation_quiet',return_value=None))
        old_command=p.command
        self.stack.enter_context(mock.patch.object(p,'command',side_effect=lambda *a,**kw:
            p.CLASSIC_REVIEWED_CORE.encode()if a[0]=='dpkg-query'else old_command(*a,**kw)))
        self.originals={}
        for kernel in t.kernels:
            prefix='usr/lib/modules/'+kernel+'/kernel/'
            raw=cpio([(prefix+'drivers/block/virtio_blk.ko',b'nonbooted storage canary',REG),
                      (prefix+'drivers/net/virtio_net.ko',b'nonbooted network canary',REG)])
            path=t.boot/('initrd.img-'+kernel);path.write_bytes(raw);self.originals[kernel]=raw
        def build(kernel,*,nonce):
            t.counter+=1;path=t.boot/('.classic-candidate-'+str(t.counter));prefix='usr/lib/modules/'+kernel+'/kernel/'
            path.write_bytes(cpio([(prefix+'drivers/block/virtio_blk.ko',b'nonbooted storage canary',REG),
                ('etc/aegis-initrd-id',nonce.encode()+b'\n',REG)]));return path
        self.build=self.stack.enter_context(mock.patch.object(classic,'build_candidate',side_effect=build,create=True))
        def proof(kernel,image,*,nonce):
            entries=p.archive_entries(image)
            self.assertEqual(entries['etc/aegis-initrd-id']['data'],nonce.encode()+b'\n')
            return dict(initrd_sha256=p.sha_file(image),build_nonce=nonce,
                kernel_modules=sorted(name for name in entries if '.ko' in name),
                archive_projection_sha256='c'*64,installed_acceptance=False)
        self.proof=self.stack.enter_context(mock.patch.object(classic,'verify_archive',side_effect=proof))
