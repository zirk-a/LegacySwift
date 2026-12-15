#!/usr/bin/env python3
# Legacy development toolchain for iOS ARMv7.
import argparse, datetime, hashlib, json, os, re, shlex, shutil, subprocess, sys, tempfile
from pathlib import Path
HOME = Path.home()
ENV = dict(os.environ, PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:"+os.environ.get("PATH",""))
DEV = Path("/Applications/Xcode-13.4.1.app/Contents/Developer")
def configure(xcode):
    global DEV
    DEV = Path(xcode).expanduser().resolve()/"Contents/Developer"
    ENV["DEVELOPER_DIR"] = str(DEV)
def resolve_layout(path):
    path = Path(path).expanduser().resolve()
    data = json.loads(path.read_text())
    return path.parent, data
def check(c, **kw):
    return subprocess.check_output([str(x) for x in c],env=ENV,**kw)
def log(*a):
    print(*a,flush=True)
def new_directory(base, name):
    base.mkdir(parents=True, exist_ok=True)
    number = 1
    while True:
        folder = base / (name if number == 1 else name + '-' + str(number))
        try:
            folder.mkdir()
            return folder
        except FileExistsError:
            number += 1

def stamp():
    return datetime.datetime.now().strftime("%Y%m%d-%H%M%S")+"-"+str(os.getpid())
def run(c,**kw):
    log("EXEC",shlex.join([str(x) for x in c]))
    subprocess.run([str(x) for x in c],env=ENV,check=True,**kw)
def sha(b): return hashlib.sha256(b).hexdigest()

# Finder / macOS tar can expose AppleDouble metadata on external filesystems.
# Automatic discovery must not treat a metadata sidecar as a Mach-O component.
def release_metadata(p):
    return p.name.startswith("._") or p.name == ".DS_Store"

def release_files(root, pattern):
    return sorted(p for p in root.glob(pattern) if p.is_file() and not release_metadata(p))

def publish_ipa(part, dest):
    # Exclusive publication works on volumes without hard-link support.
    # No existing IPA is replaced. Remove only an output created by this call.
    created = False
    try:
        with part.open("rb") as src:
            with dest.open("xb") as out:
                created = True
                shutil.copyfileobj(src, out, 1024*1024)
    except BaseException:
        if created:
            dest.unlink()
        raise

def release_sign(ldid, opt, target):
    # ldid may need filesystem operations unavailable on USB/network volumes.
    # Sign a data-only copy on the Mac's local filesystem, with the same basename.
    # TMPDIR from the caller may point to external storage: override it here.
    target = Path(target)
    with tempfile.TemporaryDirectory(prefix="LegacySwift-sign-", dir="/private/var/tmp") as tmpdir:
        local = Path(tmpdir) / target.name
        shutil.copyfile(target, local)
        local.chmod(0o755)
        command = [str(ldid), str(opt), str(local)]
        log("SIGN_LOCAL", target, "VIA", local)
        log("EXEC", shlex.join(command))
        subprocess.run(command, env=dict(ENV, TMPDIR=tmpdir), cwd=tmpdir, check=True)
        if not local.is_file() or local.stat().st_size == 0:
            raise RuntimeError("ldid did not produce a signed file: " + str(target))
        fd, pending = tempfile.mkstemp(prefix=".legacy-signed-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as out, local.open("rb") as src:
                shutil.copyfileobj(src, out, 1024*1024)
            os.chmod(pending, 0o755)
            os.replace(pending, target)
        finally:
            if os.path.exists(pending):
                os.unlink(pending)
        log("SIGN_LOCAL_PASS", target)

def legacy_custom(key,s,proj,env):
    raw=s.get(key,"").strip()
    if not raw: raise RuntimeError("Set the custom script: "+key)
    path=Path(os.path.expanduser(raw))
    if not path.is_absolute():path=proj.parent/path
    if not path.is_file() or not os.access(path,os.X_OK):raise RuntimeError("Custom script not executable: "+str(path))
    log("EXEC_CUSTOM",path)
    subprocess.run([str(path)],cwd=proj.parent,env=env,check=True)
def legacy_mach(path):
    import struct
    b=path.read_bytes()
    if len(b)<28: raise RuntimeError("Truncated Mach-O: "+str(path))
    magic,cpu,sub,kind,n,sz,flags=struct.unpack_from("<7I",b)
    if magic!=0xfeedface or cpu!=12 or sub&0xffffff!=9 or 28+sz>len(b):
        raise RuntimeError("Expected ARMv7 Mach-O: "+str(path))
    deps=[]; opts=[]; weak=[]; rpaths=[]; minos=[]; off=28; sy=None
    for _ in range(n):
        c,l=struct.unpack_from("<II",b,off)
        if l<8 or off+l>28+sz: raise RuntimeError("Invalid load command")
        if c in (0xc,0xd,0x80000018,0x8000001f,0x80000023,0x20,0x8000001c):
            x=struct.unpack_from("<I",b,off+8)[0]
            if x>=l:raise RuntimeError("Invalid Mach-O path")
            val=b[off+x:off+l].split(b"\0",1)[0].decode()
            if c==0x8000001c:rpaths.append(val)
            else:deps.append((c,val))
        elif c==0x2d:
            count=struct.unpack_from("<I",b,off+8)[0]
            q=off+12;a=[]
            for j in range(count):
                end=b.index(b"\0",q,off+l);a.append(b[q:end].decode());q=end+1
            opts.append(a)
        elif c==2:sy=struct.unpack_from("<4I",b,off+8)
        elif c==0x25:minos.append(struct.unpack_from("<I",b,off+8)[0])
        elif c==0x32:minos.append(struct.unpack_from("<I",b,off+12)[0])
        off+=l
    if sy:
        so,num,st,ss=sy
        for j in range(num):
            si,t,sect,desc,value=struct.unpack_from("<IBBHI",b,so+12*j)
            if t&0xe0 or not t&1 or t&0xe or value or not desc&0x40 or si>=ss:continue
            name=b[st+si:b.index(b"\0",st+si,st+ss)].decode()
            if name.startswith("__swift_FORCE_LOAD_$_"):weak.append(name)
    return dict(kind=kind,deps=deps,opts=opts,weak=weak,rpaths=rpaths,minos=minos)

# LEGACYXCODE_IOS5_LINK_COMPAT_R1
# Swift 5.6.3 frontend / Swift 5.1.5 runtime, ARMv7 iOS 5.x.
def swift563_link_support(clang, sdk, folder, target):
    if str(target) not in ('armv7-apple-ios5.0', 'armv7-apple-ios5.1'):
        raise RuntimeError('Swift 5.6.3 iOS5 link support requested for another target')
    from pathlib import Path
    import subprocess
    folder=Path(folder)
    source=folder/'LegacySwift563LinkSupport.c'
    obj=folder/'LegacySwift563LinkSupport.o'
    # Conservative stack-allocation decision: use the existing heap path.
    # Swift stdlib/public/stubs/Stubs.cpp and IRGen/IRGenModule.cpp, 5.6.3 release.
    # The seven force-load symbols are common data markers, not API implementations.
    text='''__attribute__((weak)) _Bool swift_stdlib_isStackAllocationSafe(__SIZE_TYPE__ byteCount, __SIZE_TYPE__ alignment) {
    (void)byteCount; (void)alignment; return 0;
}
'''
    for name in ('swiftAVFoundation','swiftCoreAudio','swiftCoreMIDI','swiftCoreMedia','swiftMediaPlayer','swiftUniformTypeIdentifiers','swiftsimd'):
        text+='unsigned char legacy_force_'+name+' __asm__("__swift_FORCE_LOAD_$_'+name+'");\n'
    source.write_text(text)
    subprocess.run([str(clang),'-target',str(target),'-isysroot',str(sdk),'-x','c','-std=c99','-Os','-fcommon','-fno-stack-protector','-c',str(source),'-o',str(obj)],check=True)
    print('LEGACY_SWIFT563_LINK_SUPPORT',target,flush=True)
    return obj


def retain_native_uikit(main, raw):
    # Keep the existing binding ordinals; append the original strong native
    # UIKit load command after all existing commands, before final signing.
    import struct
    from pathlib import Path
    native='/System/Library/Frameworks/UIKit.framework/UIKit'
    compat='@rpath/libUIKitCompat.dylib'
    def read_commands(data):
        if len(data)<28 or data[:4]!=b'\xce\xfa\xed\xfe':
            raise RuntimeError('Expected thin little-endian ARMv7 executable')
        cpu,sub,kind,n,sz,flags=struct.unpack_from('<6I',data,4)
        if cpu!=12 or sub&0xffffff!=9 or kind!=2 or 28+sz>len(data):
            raise RuntimeError('Invalid ARMv7 executable')
        p=28; commands=[]
        for _ in range(n):
            if p+8>28+sz:raise RuntimeError('Truncated load command')
            c,l=struct.unpack_from('<II',data,p)
            if l<8 or l%4 or p+l>28+sz:raise RuntimeError('Invalid load command')
            name=None
            if c in (0xc,0x80000018,0x8000001f,0x80000023,0x20):
                if l<24:raise RuntimeError('Invalid dylib command')
                off=struct.unpack_from('<I',data,p+8)[0]
                if not 24<=off<l:raise RuntimeError('Invalid dylib path')
                name=data[p+off:p+l].split(b'\0',1)[0].decode()
            commands.append((c,p,l,name));p+=l
        if p!=28+sz:raise RuntimeError('Invalid load command size')
        return n,sz,commands
    main=Path(main); b=main.read_bytes();n,sz,cmds=read_commands(b)
    if not any(name==compat for _,_,_,name in cmds):return
    if any(c==0xc and name==native for c,_,_,name in cmds):return
    original=Path(raw).read_bytes();_,_,orig=read_commands(original)
    donors=[original[p:p+l] for c,p,l,name in orig if c==0xc and name==native]
    if len(donors)!=1:raise RuntimeError('Original strong UIKit load command missing; cannot preserve native UIKit safely')
    donor=donors[0];end=28+sz;limit=len(b)
    for c,p,l,_ in cmds:
        if c==1:
            if l<56:raise RuntimeError('Invalid segment')
            ns=struct.unpack_from('<I',b,p+48)[0]
            if 56+68*ns>l:raise RuntimeError('Invalid sections')
            fileoff,filesize=struct.unpack_from('<II',b,p+32)
            if fileoff and filesize:limit=min(limit,fileoff)
            for i in range(ns):
                q=p+56+68*i;length,off=struct.unpack_from('<II',b,q+36);flags=struct.unpack_from('<I',b,q+56)[0]
                if length and off and flags&255 not in (1,12,18):limit=min(limit,off)
        elif c in (0x22,0x80000022):
            if l<48:raise RuntimeError('Invalid dyld info')
            for j in range(5):
                off,length=struct.unpack_from('<II',b,p+8+j*8)
                if off and length:limit=min(limit,off)
        elif c==2:
            if l<24:raise RuntimeError('Invalid symtab')
            so,count,st,ss=struct.unpack_from('<4I',b,p+8)
            if so and count:limit=min(limit,so)
            if st and ss:limit=min(limit,st)
    if end+len(donor)>limit or any(b[end:end+len(donor)]):
        raise RuntimeError('Missing zero-filled Mach-O header padding for native UIKit')
    out=bytearray(b);out[end:end+len(donor)]=donor;struct.pack_into('<II',out,16,n+1,sz+len(donor))
    main.write_bytes(out)
    print('LEGACY_NATIVE_UIKIT_RETAINED',flush=True)

def native_legacy_metadata(main):
    import struct
    UI=b'_OBJC_CLASS_$_UIRefreshControl'
    MODERN=b'setActive:withOptions:error:'
    LEGACY=b'setActive:error:'

    def fail(tag,detail=''):
        print('IOS5_POSTLINK_FAIL='+str(tag),flush=True)
        if detail:
            print('IOS5_POSTLINK_DETAIL='+str(detail).replace('\n',' | ')[:4000],flush=True)
        raise SystemExit(80)

    class M:
        def __init__(self,data,label='main'):
            self.data=data if isinstance(data,(bytes,bytearray)) else bytes(data)
            self.label=label
            if self.data[:4]==b'\xce\xfa\xed\xfe': self.E='<'
            elif self.data[:4]==b'\xfe\xed\xfa\xce': self.E='>'
            else: fail('MACHO_MAGIC',label)
            if len(self.data)<28: fail('MACHO_SHORT',label)
            h=struct.unpack_from(self.E+'7I',self.data,0)
            self.ncmds=h[4]; self.sizeofcmds=h[5]
            self.segments=[]; self.sections=[]; self.dyld=None
            self.unixthread=0; self.lcmain=0
            off=28; end=28+self.sizeofcmds
            for idx in range(self.ncmds):
                if off+8>end or off+8>len(self.data): fail('LOADCMD_OOB',idx)
                cmd,cs=struct.unpack_from(self.E+'2I',self.data,off)
                if cs<8 or off+cs>end or off+cs>len(self.data): fail('BAD_CMDSIZE',idx)
                if cmd==1:
                    v=struct.unpack_from(self.E+'2I16s8I',self.data,off)
                    seg=v[2].split(b'\0',1)[0].decode(errors='replace')
                    vmaddr,vmsize,fileoff,filesize,maxprot,initprot,nsects,flags=v[3:]
                    self.segments.append({'name':seg,'vmaddr':vmaddr,'vmsize':vmsize,'fileoff':fileoff,'filesize':filesize})
                    so=off+56
                    for si in range(nsects):
                        if so+(si+1)*68>off+cs: fail('SECTION_OOB',si)
                        x=struct.unpack_from(self.E+'16s16s9I',self.data,so+si*68)
                        self.sections.append({'sectname':x[0].split(b'\0',1)[0].decode(errors='replace'),'segname':x[1].split(b'\0',1)[0].decode(errors='replace'),'addr':x[2],'size':x[3],'offset':x[4]})
                elif cmd in (0x22,0x80000022):
                    self.dyld=struct.unpack_from(self.E+'12I',self.data,off)[2:]
                elif cmd==0x5:
                    self.unixthread+=1
                elif cmd==0x80000028:
                    self.lcmain+=1
                off+=cs
            if off!=end: fail('LOADCMD_TOTAL')
        def vm_to_file(self,vm,n=1):
            for s in self.segments:
                if s['vmaddr']<=vm and vm+n<=s['vmaddr']+s['filesize']:
                    fo=s['fileoff']+(vm-s['vmaddr'])
                    if fo+n<=len(self.data): return fo
            return None
        def u32_vm(self,vm):
            fo=self.vm_to_file(vm,4)
            if fo is None: fail('VM_UNMAPPABLE',hex(vm))
            return struct.unpack_from(self.E+'I',self.data,fo)[0]
        def cstring_vm(self,vm,maxn=512):
            fo=self.vm_to_file(vm,1)
            if fo is None: fail('CSTRING_UNMAPPABLE',hex(vm))
            z=self.data.find(b'\0',fo,min(len(self.data),fo+maxn))
            if z<0: fail('CSTRING_NUL',hex(vm))
            return self.data[fo:z]
        def sections_named(self,n):
            return [s for s in self.sections if s['sectname']==n]

    def ops(m,target):
        if m.dyld is None: return []
        raw=m.data
        rebase_off,rebase_size,bind_off,bind_size,weak_off,weak_size,lazy_off,lazy_size,export_off,export_size=m.dyld
        def uleb(i,e):
            while i<e:
                x=raw[i]; i+=1
                if not x&0x80: return i
            fail('ULEB_EOF')
        def scan(start,size,label):
            i=start; e=start+size; out=[]
            while i<e:
                pos=i; by=raw[i]; i+=1; op=by&0xf0; im=by&0x0f
                if op==0x00: continue
                if op==0x10: pass
                elif op==0x20: i=uleb(i,e)
                elif op==0x30: pass
                elif op==0x40:
                    z=raw.find(b'\0',i,e)
                    if z<0: fail('BIND_STRING')
                    if raw[i:z]==target: out.append((pos,im,label))
                    i=z+1
                elif op==0x50: pass
                elif op==0x60: i=uleb(i,e)
                elif op in (0x70,0x80): i=uleb(i,e)
                elif op==0x90: pass
                elif op==0xa0: i=uleb(i,e)
                elif op==0xb0: pass
                elif op==0xc0: i=uleb(i,e); i=uleb(i,e)
                elif op==0xd0:
                    if im==0: i=uleb(i,e)
                    elif im!=1: fail('THREADED_BIND')
                else: fail('BIND_OPCODE',hex(op))
            return out
        out=[]
        for o,z,n in ((bind_off,bind_size,'bind'),(weak_off,weak_size,'weak'),(lazy_off,lazy_size,'lazy')):
            if z: out.extend(scan(o,z,n))
        return out

    def class_state(m):
        raw=m.data; E=m.E; classes=[]
        for s in m.sections:
            if s['sectname'] not in ('__objc_classlist','__objc_nlclslist'): continue
            if s['size']%4 or s['offset']+s['size']>len(raw): fail('CLASSLIST_LAYOUT')
            for i in range(s['size']//4):
                v=struct.unpack_from(E+'I',raw,s['offset']+i*4)[0]
                if v and v not in classes: classes.append(v)
        objs=[]; role={}
        for c in classes:
            co=m.vm_to_file(c,20)
            if co is None: fail('CLASS_UNMAPPABLE',hex(c))
            if c not in objs: objs.append(c); role[c]='CLASS'
            meta=struct.unpack_from(E+'I',raw,co)[0]
            if m.vm_to_file(meta,20) is None: fail('META_UNMAPPABLE',hex(meta))
            if meta not in objs: objs.append(meta); role[meta]='METACLASS'
        low=[]
        for v in objs:
            fo=m.vm_to_file(v,20)
            d=struct.unpack_from(E+'I',raw,fo+16)[0]
            if d&3: low.append((v,fo+16,d,d&3,role[v]))
        return classes,objs,low

    def patch_dualview_ui(path):
        raw=bytearray(path.read_bytes()); before=bytes(raw); m=M(raw,'pre')
        classes,objs,low=class_state(m)
        cl=[x for x in low if x[4]=='CLASS']; ml=[x for x in low if x[4]=='METACLASS']
        if ml: fail('METACLASS_LOWBIT',len(ml))
        changed=[]
        if cl:
            if any(x[3]!=1 for x in cl): fail('CLASS_LOWBIT_VALUE')
            ts=m.sections_named('__swift5_types')
            if len(ts)!=1: fail('SWIFT5_TYPES_COUNT',len(ts))
            t=ts[0]
            if t['size']<4 or t['size']%4 or t['offset']+t['size']>len(raw): fail('SWIFT5_TYPES_LAYOUT')
            descs=set()
            for j in range(t['size']//4):
                rel=struct.unpack_from(m.E+'i',raw,t['offset']+j*4)[0]
                kind=rel&3
                if kind>1: continue
                target=(t['addr']+j*4+(rel&~3))&0xffffffff
                if kind==1:
                    fo=m.vm_to_file(target,4)
                    if fo is None: continue
                    target=struct.unpack_from(m.E+'I',raw,fo)[0]&~3
                descs.add(target)
            fallback=set()
            for c in {x[0] for x in cl}:
                co=m.vm_to_file(c,48)
                if co is None:fail('SWIFT_CLASS_UNMAPPABLE',hex(c))
                desc=struct.unpack_from(m.E+'I',raw,co+44)[0]
                if desc and desc in descs: fallback.add(c)
            if fallback!={x[0] for x in cl}: fail('DUALVIEW_SET_MISMATCH')
            if m.sections_named('__swift5_ios5cls'): fail('PRIVATE_SECTION')
            for vm,field,d,lo,role in cl:
                raw[field:field+4]=struct.pack(m.E+'I',d&~3); changed.append(field)
        uops=ops(m,UI)
        for pos,im,stream in uops:
            if im==0:
                if raw[pos]!=0x40: fail('UIREFRESH_OPCODE')
                raw[pos]=0x41; changed.append(pos)
            elif im!=1:
                fail('UIREFRESH_IMMEDIATE',im)
        after=bytes(raw)
        dif=[i for i,(a,b) in enumerate(zip(before,after)) if a!=b]
        if dif!=sorted(changed): fail('PATCH_LOCALITY',f'{len(dif)}|{len(changed)}')
        if changed: path.write_bytes(after)
        post=M(path.read_bytes(),'post')
        _,_,postlow=class_state(post)
        if postlow: fail('POST_LOWBIT',len(postlow))
        for pos,im,stream in ops(post,UI):
            if im!=1: fail('POST_UIREFRESH')
        print('IOS5_DUALVIEW_ACTION='+('PATCH' if cl else 'NOOP'))
        print('IOS5_UIREFRESH_ACTION='+('PATCH_OR_ALREADY_WEAK' if uops else 'NOOP'))
        print('IOS5_CLASS_LOWBIT_PATCH_COUNT='+str(len(cl)))

    def patch_selector(path):
        raw=bytearray(path.read_bytes()); before=bytes(raw); m=M(raw,'selector')
        needle=MODERN+b'\0'; replacement=LEGACY+b'\0'+b'\0'*(len(needle)-len(LEGACY)-1)
        hits=[]
        for sec in m.sections_named('__objc_methname'):
            start=sec['offset']; end=start+sec['size']; pos=start
            while True:
                i=raw.find(needle,pos,end)
                if i<0: break
                hits.append((i,sec)); pos=i+1
        if not hits:
            print('IOS5_SETACTIVE_ACTION=NOOP')
            return
        refs=m.sections_named('__objc_selrefs')
        for fo,sec in hits:
            vm=sec['addr']+(fo-sec['offset'])
            slots=[]
            for r in refs:
                if r['size']%4 or r['offset']+r['size']>len(raw): fail('SELREF_LAYOUT')
                for j in range(r['size']//4):
                    ptr=struct.unpack_from(m.E+'I',raw,r['offset']+j*4)[0]
                    if ptr==vm: slots.append(r['addr']+j*4)
            if not slots: fail('SELREF_MISSING',hex(vm))
            raw[fo:fo+len(needle)]=replacement
        if len(raw)!=len(before): fail('SELECTOR_SIZE')
        path.write_bytes(bytes(raw))
        post=M(path.read_bytes(),'selector_post')
        for fo,sec in hits:
            vm=sec['addr']+(fo-sec['offset'])
            if post.cstring_vm(vm)!=LEGACY: fail('SELECTOR_POST')
        print('IOS5_SETACTIVE_ACTION=PATCH')
        print('IOS5_SETACTIVE_PATCH_COUNT='+str(len(hits)))

    patch_dualview_ui(main)
    patch_selector(main)
    m=M(main.read_bytes(),"final")
    if m.lcmain!=0 or m.unixthread!=1: fail("LEGACY_ENTRYPOINT", (m.lcmain,m.unixthread))
    print("IOS5_METADATA_PASS",flush=True)
def link_and_package(proj,m,d,s,cfg,link,post,folder,obj,module,env,native_objects=(),uses_swift=True,rust_archives=(),go_archives=(),wasm_archives=(),runtime=None,output_dir=None,raw_input=None):
    import re,struct,zipfile,plistlib
    rt=Path(runtime);fw=rt/"Frameworks";support=rt/"LinkSupport"
    deployment=s.get('IPHONEOS_DEPLOYMENT_TARGET','5.0')
    if deployment not in ('5.0','5.1'):raise RuntimeError('Unsupported iOS5 link profile: '+str(deployment))
    target='armv7-apple-ios'+deployment
    expected_minos=0x50000 if deployment=='5.0' else 0x50100
    bin=DEV/"Toolchains/XcodeDefault.xctoolchain/usr/bin"
    clang=bin/"clang";install=bin/"install_name_tool"
    if not install.is_file():install=Path("/usr/bin/install_name_tool")
    ldid=shutil.which("ldid",path=ENV["PATH"])
    sdk=Path(s["SDKROOT"])
    if not sdk.is_dir():raise RuntimeError("Missing selected iPhoneOS SDK")
    raw=folder/(module+".raw")
    objects=[obj,*native_objects]
    log("LINK_INPUTS",len(objects),"RUST_ARCHIVES",len(rust_archives),"GO_ARCHIVES",len(go_archives),"WASM_ARCHIVES",len(wasm_archives),"SWIFT_RUNTIME",uses_swift)
    custom_env=dict(env,LEGACY_PROJECT_PATH=str(proj),LEGACY_TARGET=m["native_name"],
                    LEGACY_CONFIGURATION=cfg,LEGACY_DEPLOYMENT_TARGET=deployment,
                    LEGACY_SDKROOT=str(sdk),LEGACY_RUNTIME_ROOT=str(rt),
                    LEGACY_OBJECT=str(obj),LEGACY_OBJECTS_JSON=json.dumps(list(map(str,objects))),LEGACY_RAW_EXECUTABLE=str(raw),
                    LEGACY_OUTPUT_DIR=str(folder),LEGACY_RUST_ARCHIVES_JSON=json.dumps(list(map(str,rust_archives))),LEGACY_GO_ARCHIVES_JSON=json.dumps(list(map(str,go_archives))),LEGACY_WASM_ARCHIVES_JSON=json.dumps(list(map(str,wasm_archives))))
    if raw_input is not None:
        shutil.copy2(raw_input,raw)
    elif link=="Custom":
        legacy_custom("LEGACY_LINK_SCRIPT",s,proj,custom_env)
    elif link in ("Automatic","Apple ld64","LegacySwift"):
        libs=release_files(fw,"libswift*.dylib") if uses_swift else []
        if uses_swift and not libs:raise RuntimeError("Missing LegacySwift runtime libraries")
        infos=[legacy_mach(o) for o in objects]
        info={"opts":[row for i in infos for row in i["opts"]],"weak":[w for i in infos for w in i["weak"]]}
        sdk_fws={"Foundation","UIKit","CoreFoundation","CoreGraphics","CoreImage","QuartzCore","CoreText",
                 "Security","CFNetwork","SystemConfiguration","CoreVideo","OpenGLES","ImageIO",
                 "AudioToolbox","AVFoundation","CoreMedia","MediaPlayer","MobileCoreServices","AssetsLibrary",
                 "MapKit","AddressBook","AddressBookUI","QuickLook","Accelerate","CoreLocation","CoreMotion",
                 "GameKit","StoreKit","CoreAudio","CoreTelephony","MessageUI","iAd","EventKit","EventKitUI",
                 "CoreData","Accounts","Twitter","GLKit","ExternalAccessory","CoreBluetooth"}
        # SDK link candidates, not a declaration that these frameworks exist on iOS 5.
        # Preserve the SDK's real definitions and ld64 dead_strip_dylibs behavior.
        # The historical AVFoundation input must precede its modern audio split.
        sdk_autolink_candidates={"AVFAudio","CoreMIDI","MediaToolbox","UniformTypeIdentifiers"}
        sdk_fws.update(sdk_autolink_candidates)
        # Modern transitive overlay autolink is not an explicit application link request.
        modern={"Combine","Metal","UserNotifications","FileProvider","DataDetection","Accessibility","IOSurface","AdSupport"}
        frames={"Foundation","UIKit","CoreFoundation","CoreGraphics","QuartzCore"}
        syslibs={"System","objc","c++"}
        if go_archives:
            frames.update(("Security","SystemConfiguration"))
            syslibs.add("resolv")
        for row in info["opts"]:
            if len(row)==2 and row[0]=="-framework":
                name=row[1]
                if name in sdk_fws:
                    frames.add(name)
                    if name in sdk_autolink_candidates:log("SDK_AUTOLINK_CANDIDATE",name,"DEVICE_COMPATIBILITY_NOT_IMPLIED")
                elif name in modern:log("MODERN_TRANSITIVE_AUTOLINK_OMITTED",name)
                else:raise RuntimeError("Unsupported autolink framework: "+name)
            elif len(row)==1 and row[0].startswith("-l"):
                name=row[0][2:]
                if not name.startswith("swift"):syslibs.add(name)
            else:raise RuntimeError("Unsupported object autolink: "+repr(row))
        # Resolve explicit link flags, rather than silently dropping a user dependency.
        flags=s.get("OTHER_LDFLAGS","")
        flags=flags if isinstance(flags,list) else shlex.split(flags)
        flags=[x for x in flags if x not in ("$(inherited)","${inherited}")]
        o=d["objects"];app=o[m["native_id"]]
        explicit_archives=[]
        parents={}
        for gid,g in o.items():
            if g.get("isa")=="PBXGroup":
                for child in g.get("children",[]):parents.setdefault(child,[]).append(gid)
        def resolve_link_ref(i,seen=()):
            if i in seen:raise RuntimeError("Link reference group cycle")
            ref=o[i];tree=ref.get("sourceTree","<group>");path=ref.get("path","")
            if tree=="<group>":
                par=parents.get(i,[])
                if len(par)>1:raise RuntimeError("Ambiguous link reference")
                base=resolve_link_ref(par[0],seen+(i,)) if par else proj.parent
            elif tree in ("SOURCE_ROOT","SRCROOT"):base=proj.parent
            elif tree=="<absolute>":base=Path("/")
            else:raise RuntimeError("Unsupported link reference tree: "+tree)
            if "$(" in path or "${" in path:raise RuntimeError("Unresolved link reference: "+path)
            return (base/path).resolve()
        for ph in app.get("buildPhases",[]):
            phase=o[ph]
            if phase.get("isa")!="PBXFrameworksBuildPhase":continue
            for fid in phase.get("files",[]):
                bf=o[fid]; rid=bf.get("fileRef")
                if not rid:raise RuntimeError("Unsupported build product link reference")
                ref=o[rid];name=Path(ref.get("path",ref.get("name",""))).name
                if bf.get("settings",{}).get("ATTRIBUTES"):
                    raise RuntimeError("Explicit link attributes require Custom linking: "+name)
                if ref.get("sourceTree")=="SDKROOT" and name.endswith(".framework"):
                    frames.add(name[:-10])
                elif ref.get("sourceTree")=="SDKROOT" and name.startswith("lib") and name.endswith((".tbd",".dylib",".a")):
                    syslibs.add(name[3:].rsplit(".",1)[0])
                elif name.endswith((".a",".o")):
                    p=resolve_link_ref(rid)
                    if not p.is_file():raise RuntimeError("Missing explicit link item: "+str(p))
                    explicit_archives.append(str(p))
                else:raise RuntimeError("Non-SDK dynamic framework requires Custom linking: "+name)
        # objc_allocWithZone is absent on iOS 5. Supply its actual Objective-C allocation
        # semantics using allocWithZone:, not a dummy or a modern runtime dependency.
        compat=folder/"LegacySwiftAllocation.c"
        compat.write_text("""#include <objc/runtime.h>
#include <objc/message.h>
__attribute__((visibility("default"))) id objc_allocWithZone(Class cls) {
    return ((id (*)(id, SEL, void *))objc_msgSend)((id)cls, sel_registerName("allocWithZone:"), (void *)0);
}
""")
        compat_o=folder/"LegacySwiftAllocation.o"
        run([clang,"-target",target,"-isysroot",sdk,"-fno-objc-arc","-c",compat,"-o",compat_o])
        cmd=[str(clang),"-B"+str(bin),"-target",target,"-isysroot",str(sdk),
             "-nostartfiles",str(support/"crt1.3.1.o"),*map(str,objects),str(compat_o),str(support/"atomic-armv7.o"),
             "-Xlinker","-headerpad","-Xlinker","4000","-Xlinker","-ignore_auto_link",
             "-Xlinker","-S","-Xlinker","-dead_strip_dylibs","-L"+str(fw),"-Xlinker","-rpath","-Xlinker","@executable_path/Frameworks"]
        # Explicit runtime files prevent the SDK's modern Swift stub libraries from winning.
        cmd+=explicit_archives+list(map(str,rust_archives))+list(map(str,go_archives))+list(map(str,wasm_archives))+list(map(str,libs))
        ordered_frames=sorted(frames)
        if "AVFAudio" in frames and "AVFoundation" in frames:
            ordered_frames.remove("AVFAudio")
            ordered_frames.insert(ordered_frames.index("AVFoundation")+1,"AVFAudio")
        for name in ordered_frames:
            if name not in sdk_fws:raise RuntimeError("Unsupported SDK framework: "+name)
            if not (sdk/"System/Library/Frameworks"/(name+".framework")).is_dir():
                # IOSurface is private/unavailable in some SDKs and is transitive to modern overlays.
                if name=="IOSurface" and name not in flags:
                    log("TRANSITIVE_FRAMEWORK_NOT_IN_SDK",name);continue
                raise RuntimeError("SDK framework missing: "+name)
            cmd+=["-framework",name]
        cmd+=["-l"+n for n in sorted(syslibs)]
        for a in release_files(support,"*.a"):
            if a.name.startswith("libswiftCompatibility") and not uses_swift:continue
            if a.name=="libarclite_iphoneos.a" or a.name.startswith("libswiftCompatibility"):
                cmd+=["-Xlinker","-force_load","-Xlinker",str(a)]
            elif a.name=="libclang_rt.ios.armv7.a":cmd.append(str(a))
            else:raise RuntimeError("Unexpected link support archive: "+a.name)
        # Only known weak FORCE_LOAD metadata for absent Swift overlays may stay unresolved.
        # All actual undefined API/function symbols must still be resolved by ld.
        absent={"swiftCoreFoundation","swiftCoreImage","swiftDataDetection","swiftFileProvider","swiftMetal","swiftQuartzCore"}
        for symbol in sorted(set(info["weak"])):
            if symbol.split("$_",1)[-1] in absent:
                cmd+=["-Xlinker","-U","-Xlinker",symbol]
                log("WEAK_OVERLAY_MARKER",symbol)
        # Explicit mapping for re-exported local compatibility providers.
        for dylib in (release_files(fw,"*.dylib") if uses_swift else []):
            for c,name in legacy_mach(dylib)["deps"]:
                if c==0xd and name.startswith(("@rpath/","@loader_path/")):
                    cmd+=["-Xlinker","-dylib_file","-Xlinker",name+":"+str(dylib)]
        for key,opt in (("LIBRARY_SEARCH_PATHS","-L"),("FRAMEWORK_SEARCH_PATHS","-F")):
            value=s.get(key,"")
            for x in (value if isinstance(value,list) else shlex.split(value)):
                if x in ("$(inherited)","${inherited}"):continue
                if "$(" in x or "${" in x:raise RuntimeError("Unresolved "+key+": "+x)
                cmd += [opt,str((proj.parent/x).resolve())]
        if uses_swift:cmd.append(str(swift563_link_support(clang,sdk,folder,target)))
        cmd+=flags+["-o",str(raw)]
        log("LINK_BEGIN",shlex.join(cmd))
        subprocess.run(cmd,cwd=proj.parent,env=env,check=True)
    else:raise RuntimeError("Local compiler supports Automatic / Apple ld64 / LegacySwift / Custom linking")
    rawinfo=legacy_mach(raw)
    if rawinfo["kind"]!=2:raise RuntimeError("Link backend did not produce MH_EXECUTE")
    log("LINK_PASS",raw)
    if post=="Disabled":
        dest=Path(output_dir)/(module+"-Raw-"+cfg+"-"+stamp()+".macho")
        with dest.open("xb") as h:
            with raw.open("rb") as f:shutil.copyfileobj(f,h)
        log("RESULT=LINK_ONLY_PASS",dest);return
    if post not in ("Automatic","LegacySwift","Custom"):raise RuntimeError("Unsupported local post-link backend")
    name=s.get("PRODUCT_NAME") or module
    executable=s.get("EXECUTABLE_NAME") or name
    for x in (name,executable):
        if not x or x in (".","..") or "/" in x or "\0" in x:raise RuntimeError("Invalid application name")
    payload=folder/"Payload";app=payload/(name+".app");app.mkdir(parents=True)
    main=app/executable;shutil.copy2(raw,main);main.chmod(0o755)
    destfw=app/"Frameworks";destfw.mkdir()
    if uses_swift:
        for lib in release_files(fw,"*.dylib"):shutil.copy2(lib,destfw/lib.name)
    # Use the release dylibs as shipped. Only the application's new load commands
    # are adapted, exactly like the historical iOS5 UIKit/Swift postlink routes.
    if post=="Custom":
        legacy_custom("LEGACY_POSTLINK_SCRIPT",s,proj,dict(custom_env,LEGACY_APP_BUNDLE=str(app),LEGACY_EXECUTABLE=str(main)))
    else:
        changes=[]
        for c,old in rawinfo["deps"]:
            if c==0xd:continue
            basename=Path(old).name
            new=None
            if old.startswith("/usr/lib/swift/") and (destfw/basename).is_file():
                new="@rpath/"+basename
            elif uses_swift and old=="/System/Library/Frameworks/UIKit.framework/UIKit":
                new="@rpath/libUIKitCompat.dylib"
            if new and new!=old:
                changes += ["-change",old,new];log("POSTLINK_ROUTE",old,"->",new)
        if "@executable_path/Frameworks" not in rawinfo["rpaths"]:
            changes+=["-add_rpath","@executable_path/Frameworks"]
        if changes:run([install,*changes,main])
        native_legacy_metadata(main)
        retain_native_uikit(main,raw)
    final=legacy_mach(main)
    if final["kind"]!=2 or final["minos"]!=[expected_minos]:
        raise RuntimeError("Executable is not a real iOS 5.0 ARMv7 executable: "+repr(final["minos"]))
    for c,path in final["deps"]:
        if c==0xd:continue
        if path.startswith("/usr/lib/swift/"):raise RuntimeError("Unrouted Swift dependency: "+path)
        if path.startswith(("@rpath/","@loader_path/")) and not (destfw/Path(path).name).is_file() and c!=0x80000018:
            raise RuntimeError("Missing required runtime dependency: "+path)
    inf=s.get("INFOPLIST_FILE","").strip()
    info=plistlib.loads((proj.parent/inf).read_bytes()) if inf else {}
    substitutions=dict(s,EXECUTABLE_NAME=executable,PRODUCT_NAME=name)
    def expand(v):
        if isinstance(v,str):
            for _ in range(8):
                out=re.sub(r"\$\(([^()]+)\)|\$\{([^{}]+)\}",lambda m:str(substitutions.get(m[1] or m[2],m[0])),v)
                if out==v:break
                v=out
            if "$(" in v or "${" in v:raise RuntimeError("Unresolved Info.plist value: "+v)
            return v
        if isinstance(v,list):return [expand(x) for x in v]
        if isinstance(v,dict):return {k:expand(x) for k,x in v.items()}
        return v
    info=expand(info)
    bundle=s.get("PRODUCT_BUNDLE_IDENTIFIER") or info.get("CFBundleIdentifier")
    if not bundle or not re.fullmatch(r"[A-Za-z0-9.-]+",bundle):raise RuntimeError("Invalid bundle identifier")
    info.update(CFBundleExecutable=executable,CFBundleName=name,CFBundleIdentifier=bundle,
                CFBundlePackageType="APPL",MinimumOSVersion=deployment,LSRequiresIPhoneOS=True)
    info.setdefault("CFBundleVersion","1");info.setdefault("CFBundleShortVersionString","1.0")
    info.setdefault("UIDeviceFamily",[1]);info.setdefault("CFBundleInfoDictionaryVersion","6.0")
    # This profile supports programmatic UIKit apps with ordinary resources, not modern scenes/storyboards.
    for key in ("UIApplicationSceneManifest","UIMainStoryboardFile","UILaunchStoryboardName","UIMainStoryboardFile~ipad"):
        if info.get(key):raise RuntimeError("The programmatic UIKit profile does not support "+key)
    o=d["objects"];parents={}
    for gid,g in o.items():
        if g.get("isa")=="PBXGroup":
            for child in g.get("children",[]):parents.setdefault(child,[]).append(gid)
    def resolve(i,seen=()):
        if i in seen:raise RuntimeError("Resource path cycle")
        ref=o[i];tree=ref.get("sourceTree","<group>");path=ref.get("path","")
        if tree=="<group>":
            a=parents.get(i,[])
            if len(a)>1:raise RuntimeError("Ambiguous resource group")
            base=resolve(a[0],seen+(i,)) if a else proj.parent
        elif tree in ("SOURCE_ROOT","SRCROOT"):base=proj.parent
        else:raise RuntimeError("Unsupported resource source tree: "+tree)
        return (base/path).resolve()
    for ph in o[m["native_id"]].get("buildPhases",[]):
        phase=o[ph]
        if phase.get("isa")!="PBXResourcesBuildPhase":continue
        for fid in phase.get("files",[]):
            ref=o[fid].get("fileRef")
            if not ref or o[ref].get("isa")!="PBXFileReference":raise RuntimeError("This profile does not compile localized/storyboard resource groups")
            f=resolve(ref)
            if not f.is_file() or f.suffix.lower() in (".storyboard",".xib",".xcassets",".plist") or f.name in (executable,"Info.plist"):
                raise RuntimeError("Unsupported compiled or conflicting resource: "+str(f))
            dest=app/f.name
            if dest.exists():raise RuntimeError("Resource collision: "+f.name)
            shutil.copy2(f,dest)
    (app/"Info.plist").write_bytes(plistlib.dumps(info,fmt=plistlib.FMT_XML))
    (app/"PkgInfo").write_bytes(b"APPL????")
    if not ldid:raise RuntimeError("Native ldid not found. Link and post-link output preserved: "+str(folder))
    # Do not inherit or invent entitlements. Only a file explicitly named in the project is used.
    ent=s.get("CODE_SIGN_ENTITLEMENTS","").strip()
    opt="-S"
    if ent:
        ep=(proj.parent/ent).resolve()
        if not ep.is_file():raise RuntimeError("Explicit entitlement file missing: "+str(ep))
        opt="-S"+str(ep)
    for f in release_files(destfw,"*.dylib"):
        release_sign(ldid,"-S",f)
    release_sign(ldid,opt,main)
    dest=Path(output_dir)/(module+"-LegacySwift-"+cfg+"-"+stamp()+".ipa")
    part=dest.with_name("."+dest.name+".partial")
    try:
        with zipfile.ZipFile(part,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for f in sorted(payload.rglob("*")):
                if f.is_file() and not any(release_metadata(x) for x in f.relative_to(payload).parents if x != Path(".")) and not release_metadata(f):z.write(f,str(f.relative_to(folder)))
        publish_ipa(part,dest)
    finally:
        if part.exists():part.unlink()
    # The IPA is published before cleanup. On external filesystems, deleting
    # a real file may also remove its AppleDouble sidecar. Cleanup must not
    # invalidate a successfully published IPA.
    log("LEGACYSWIFT_IPA_READY",dest,"BYTES",dest.stat().st_size)
    try:
        shutil.rmtree(payload)
    except OSError as exc:
        log("PAYLOAD_CLEANUP_WARNING",payload,str(exc))
    log("RESULT=LOCAL_IPA_BUILT; DEVICE_TEST_REQUIRED; LOCAL_ONLY")

def main():
    p=argparse.ArgumentParser(description="Link ARMv7 iOS 5 objects, or post-link an existing executable, using LegacySwift runtime.")
    p.add_argument("--runtime",required=True,type=Path)
    p.add_argument("--sdk",required=True,type=Path)
    p.add_argument("--xcode",default="/Applications/Xcode-13.4.1.app")
    p.add_argument("--name",required=True)
    p.add_argument("--bundle-id")
    p.add_argument("--info",type=Path)
    p.add_argument("--object",action="append",type=Path,default=[])
    p.add_argument("--archive",action="append",type=Path,default=[])
    p.add_argument("--rust-archive",action="append",type=Path,default=[])
    p.add_argument("--go-archive",action="append",type=Path,default=[])
    p.add_argument("--wasm-archive",action="append",type=Path,default=[])
    p.add_argument("--resource",action="append",type=Path,default=[])
    p.add_argument("--framework",action="append",default=[])
    p.add_argument("--library",action="append",default=[])
    p.add_argument("--link-flag",action="append",default=[])
    p.add_argument("--entitlements",type=Path)
    p.add_argument("--output-dir",required=True,type=Path)
    p.add_argument("--no-swift",action="store_true")
    p.add_argument("--link-only",action="store_true")
    p.add_argument("--postlink-only",type=Path,metavar="RAW_EXECUTABLE")
    a=p.parse_args()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*",a.name):p.error("Invalid app name")
    if a.link_only and a.postlink_only:p.error("Choose one mode")
    if not a.postlink_only and not a.object:p.error("Supply at least one --object")
    if a.postlink_only and (a.object or a.archive or a.rust_archive or a.go_archive or a.wasm_archive):p.error("Post-link only does not accept additional link inputs")
    if not a.link_only and not (a.bundle_id or a.info):p.error("--bundle-id or --info required for IPA")
    configure(a.xcode)
    out=a.output_dir.expanduser().resolve();out.mkdir(parents=True,exist_ok=True)
    folder=new_directory(out,a.name+"-work")
    def absolute(x):return x.expanduser().resolve()
    # The project graph represents explicitly supplied resources only. No Xcode project is needed.
    objects={"application":{"buildPhases":["resources"]},"resources":{"isa":"PBXResourcesBuildPhase","files":[]}}
    for i,resource in enumerate(a.resource):
        ref="res"+str(i);build="build"+str(i)
        objects[ref]={"isa":"PBXFileReference","path":str(absolute(resource)),"sourceTree":"SOURCE_ROOT"}
        objects[build]={"fileRef":ref};objects["resources"]["files"].append(build)
    settings={"SDKROOT":str(absolute(a.sdk)),"IPHONEOS_DEPLOYMENT_TARGET":"5.0","PRODUCT_NAME":a.name,"EXECUTABLE_NAME":a.name,
              "PRODUCT_BUNDLE_IDENTIFIER":a.bundle_id or "","INFOPLIST_FILE":str(absolute(a.info)) if a.info else "",
              "CODE_SIGN_ENTITLEMENTS":str(absolute(a.entitlements)) if a.entitlements else "",
              "OTHER_LDFLAGS":[*sum([["-framework",x] for x in a.framework],[]),*["-l"+x for x in a.library],*a.link_flag]}
    # The generic archives are placed before runtime libraries, as in the actual linker.
    all_archives=[absolute(x) for x in a.archive+a.rust_archive]
    link_and_package(Path.cwd()/"Standalone.xcodeproj",{"native_id":"application","native_name":a.name},
        {"objects":objects},settings,"Release","Automatic","Disabled" if a.link_only else "Automatic",
        folder,absolute(a.object[0]) if a.object else None,a.name,ENV,
        [absolute(x) for x in a.object[1:]],not a.no_swift,all_archives,
        [absolute(x) for x in a.go_archive],[absolute(x) for x in a.wasm_archive],
        runtime=absolute(a.runtime),output_dir=out,raw_input=absolute(a.postlink_only) if a.postlink_only else None)
if __name__=="__main__":main()
