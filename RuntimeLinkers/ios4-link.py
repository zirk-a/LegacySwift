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
def native_legacy_metadata(main,deployment):
    import struct
    b=main.read_bytes(); magic,cpu,sub,kind,n,sz,flags=struct.unpack_from("<7I",b)
    if (magic,cpu,sub&0xffffff,kind)!=(0xfeedface,12,9,2):raise RuntimeError("Not an ARMv7 executable")
    if 28+sz>len(b):raise RuntimeError("Truncated load commands")
    off=28; entry=[0,0]
    for _ in range(n):
        c,l=struct.unpack_from("<II",b,off)
        if l<8 or off+l>28+sz:raise RuntimeError("Invalid load command")
        if c==0x80000028:entry[0]+=1
        elif c==5:entry[1]+=1
        off+=l
    if tuple(entry) not in ((1,0),(0,1)):raise RuntimeError("Invalid native entrypoint: "+repr(entry))
    log("NATIVE_ENTRYPOINT_PASS",deployment,"LC_MAIN" if entry[0] else "LC_UNIXTHREAD")

def link_and_package(proj,m,d,s,cfg,link,post,folder,obj,module,env,native_objects=(),uses_swift=True,rust_archives=(),go_archives=(),wasm_archives=(),runtime=None,output_dir=None,raw_input=None):
    import re,struct,zipfile,plistlib
    rt=Path(runtime);fw=rt/"Frameworks";support=rt/"LinkSupport"
    deployment=s.get("IPHONEOS_DEPLOYMENT_TARGET", "5.0")
    if deployment != "4.1":raise RuntimeError("iOS4 ARMv7 expects deployment 4.1")
    target="armv7-apple-ios5.0"
    major,minor=map(int,deployment.split("."))
    expected_minos=0x40100
    log("IOS4_EXPERIMENTAL_LINK_TARGET",target)
    bin=DEV/"Toolchains/XcodeDefault.xctoolchain/usr/bin"
    clang=bin/"clang";install=bin/"install_name_tool"
    if not install.is_file():install=Path("/usr/bin/install_name_tool")
    ldid=shutil.which("ldid",path=ENV["PATH"])
    sdk=Path(s["SDKROOT"])
    if not sdk.is_dir():raise RuntimeError("Missing selected iPhoneOS SDK")
    raw=folder/(module+".raw")
    objects=[obj,*native_objects]
    universal=bool(s.get('_LEGACY_IOS4_UNIVERSAL'))
    archives=list(rust_archives)+list(go_archives)+list(wasm_archives)
    extra=[]
    if s.get('_LEGACY_CYBERKIT_ROOT'):
        ck=Path(s['_LEGACY_CYBERKIT_ROOT'])
        layout=json.loads((ck/'layout.json').read_text())
        if layout.get('minimum_ios')!='5.1':raise RuntimeError('Unexpected CyberKit layout')
        for arg in layout['link_arguments']:
            if arg=='-force_load':extra+=['-Xlinker','-force_load','-Xlinker']
            elif arg.startswith('${ROOT}/'):
                p=ck/arg[len('${ROOT}/'):]
                if not p.is_file():raise RuntimeError('Missing CyberKit input: '+str(p))
                extra.append(str(p))
            elif arg!='-lc++':extra.append(arg)
        log('IOS4_CYBERKIT_EXPERIMENTAL','ARCHIVE_MIN_IOS=5.1','IOS4_CRT_RETAINED')
    if universal and s.get('_LEGACY_CYBERKIT_ROOT') and raw_input is None and link in ("Automatic","Apple ld64","LegacySwift"):
        compat=Path(s['_LEGACY_IOS4_ATLAS']).parent/'SystemCompat.armv7.o'
        if not compat.is_file():raise RuntimeError('iOS4 system compatibility object not installed')
        objects.append(compat)
        log('IOS4_SYSTEM_COMPAT_SOURCE_OBJECT',compat.name)
        extension=compat.parent/'UniversalSystem'
        if extension.is_dir():
            extra_obj=extension/'ObjCCompat.armv7.o'
            if not extra_obj.is_file():raise RuntimeError('iOS4 ObjC extension incomplete')
            objects.append(extra_obj)
            foundation=compat.parent/'UniversalFoundation'
            if not foundation.is_dir():raise RuntimeError('Install iOS4 Universal Foundation R6 before CyberKit linking')
            for component in ('CFXPC.armv7.o','FileCoordinator.armv7.o'):
                path=foundation/component
                if not path.is_file():raise RuntimeError('iOS4 Foundation compatibility object missing '+component)
                objects.append(path)
            log('IOS4_FOUNDATION_COMPAT','CF_XPC_VALUE_CONVERSION','FILE_COORDINATION_PROCESS_LOCAL_ONLY')
            for name in ('libLaunch5.dylib','libSandbox5.dylib','libLog4.dylib','libXS4.dylib','libXPC4.dylib','libSys4Full.dylib'):
                src=extension/name;dest=fw/name
                if not src.is_file():raise RuntimeError('iOS4 provider missing '+name)
                if dest.exists():raise RuntimeError('iOS4 provider name collision '+name)
                dest.symlink_to(src.resolve())
            log('IOS4_XPC_PROVIDER_ENABLED','STATIC_CLOSURE_ONLY','DEVICE_ABI_UNVERIFIED')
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
        # These are SDK input candidates; their runtime availability is not implied.
        # Atlas resolves historical owners, and final closure checks remain mandatory.
        sdk_autolink_candidates={"AVFAudio","CoreMIDI","MediaToolbox","UniformTypeIdentifiers"}
        sdk_fws.update(sdk_autolink_candidates)
        # Modern transitive overlay autolink is not an explicit application link request.
        modern={"Combine","Metal","UserNotifications","FileProvider","DataDetection","Accessibility","IOSurface","AdSupport"}
        frames={"Foundation","UIKit","CoreFoundation","CoreGraphics","QuartzCore"}
        syslibs={"System","objc"}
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
        cmd=[str(clang),"-B"+str(bin),"-target",target,"-isysroot",str(sdk),
             "-nostartfiles","-Xlinker","-no_new_main",str(support/"crt1.3.1.o"),*map(str,objects),
             "-Xlinker","-headerpad","-Xlinker","4000","-Xlinker","-ignore_auto_link",
             "-Xlinker","-S","-Xlinker","-dead_strip_dylibs","-L"+str(fw),"-Xlinker","-rpath","-Xlinker","@executable_path/Frameworks"]
        # Explicit runtime files prevent the SDK's modern Swift stub libraries from winning.
        cmd+=explicit_archives+list(map(str,archives))+extra+list(map(str,libs))
        if uses_swift or universal:
            cmd+=list(map(str,[fw/n for n in ("libObjC4Weak.dylib","libUIKitCompat.dylib","libF5.dylib","libCF5.dylib","libCG5.dylib","libD5V7.dylib","libS4V7.dylib","libCXX4B.dylib")]))
        if universal and s.get('_LEGACY_CYBERKIT_ROOT') and (fw/'libXPC4.dylib').is_file():
            # XPC's original LC_SUB_FRAMEWORK System forbids direct clients.
            # Link its public-to-this-profile reexport bridge instead; the
            # donor stays unmodified and is resolved through -dylib_file.
            wrapper=fw/'libSys4Full.dylib'
            if not wrapper.is_file():raise RuntimeError('iOS4 XPC reexport wrapper missing')
            cmd.append(str(wrapper))
            log('IOS4_XPC_LINK_ROUTE','libSys4Full.dylib','REEXPORTS','libXPC4.dylib')
        if universal:
            # Native C++ is served by the recovered private libc++ chain, not the SDK stub.
            syslibs.discard('c++');syslibs.discard('c++abi')
            if s.get('_LEGACY_CYBERKIT_ROOT'):cmd+=['-Xlinker','-dead_strip']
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
            if universal and a.name=="libcompilerBuiltinsAtomicARMv7.a":
                objects=ios4_cyberkit_builtins(a,extra,folder,bin,env)
                if objects is not None:
                    cmd+=list(map(str,objects));continue
            cmd+=["-Xlinker","-force_load","-Xlinker",str(a)]
        cmd.append(str(ios4_swift_overlay_markers(bin/'clang', sdk, folder, env)))
        # Only known weak FORCE_LOAD metadata for absent Swift overlays may stay unresolved.
        # All actual undefined API/function symbols must still be resolved by ld.
        absent={"swiftCoreFoundation","swiftCoreImage","swiftDataDetection","swiftFileProvider","swiftMetal","swiftQuartzCore"}
        for symbol in sorted(set(info["weak"])):
            if symbol.split("$_",1)[-1] in absent and not (fw/("lib"+symbol.split("$_",1)[-1]+".dylib")).is_file():
                cmd+=["-Xlinker","-U","-Xlinker",symbol]
                log("WEAK_OVERLAY_MARKER",symbol)
        # Explicit mapping for re-exported local compatibility providers.
        for dylib in (release_files(fw,"*.dylib") if uses_swift or universal else []):
            for c,name in legacy_mach(dylib)["deps"]:
                if c==0xd and name.startswith(("@rpath/","@loader_path/")):
                    cmd+=["-Xlinker","-dylib_file","-Xlinker",name+":"+str(dylib)]
        for key,opt in (("LIBRARY_SEARCH_PATHS","-L"),("FRAMEWORK_SEARCH_PATHS","-F")):
            value=s.get(key,"")
            for x in (value if isinstance(value,list) else shlex.split(value)):
                if x in ("$(inherited)","${inherited}"):continue
                if "$(" in x or "${" in x:raise RuntimeError("Unresolved "+key+": "+x)
                cmd += [opt,str((proj.parent/x).resolve())]
        cmd+=flags+["-o",str(raw)]
        if universal and s.get('_LEGACY_CYBERKIT_ROOT'):
            adapter=Path(s['_LEGACY_IOS4_ATLAS']).parent/'UniversalConfigPage'/'ConfigPage.armv7.o'
            with tempfile.TemporaryDirectory(prefix='iOS4ConfigLink-',dir=folder) as td:
                cmd=ios4_config_page_link(cmd,Path(td),adapter)
                log("LINK_BEGIN",shlex.join(cmd))
                universal_link(cmd,proj.parent,env,Path(s['_LEGACY_IOS4_ATLAS']),sdk,fw,uses_swift)
        else:
            log("LINK_BEGIN",shlex.join(cmd))
            if universal:universal_link(cmd,proj.parent,env,Path(s['_LEGACY_IOS4_ATLAS']),sdk,fw,uses_swift)
            else:subprocess.run(cmd,cwd=proj.parent,env=env,check=True)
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
    if uses_swift or universal:
        for lib in release_files(fw,"*.dylib"):
            if uses_swift or not lib.name.startswith('libswift'):shutil.copy2(lib,destfw/lib.name)
    # Use the release dylibs as shipped. Only the application's new load commands
    # are adapted, exactly like the historical iOS5 UIKit/Swift postlink routes.
    if post=="Custom":
        legacy_custom("LEGACY_POSTLINK_SCRIPT",s,proj,dict(custom_env,LEGACY_APP_BUNDLE=str(app),LEGACY_EXECUTABLE=str(main)))
    else:
        ios4_finalize(main,destfw,Path(s["_LEGACY_IOS4_ATLAS"]),uses_swift,universal)
    final=legacy_mach(main)
    if final["kind"]!=2 or final["minos"]!=[expected_minos]:
        raise RuntimeError("Executable does not match ARMv7 iOS "+deployment+": "+repr(final["minos"]))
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
    dest=Path(output_dir)/(module+"-iOS"+deployment+"-Experimental-"+cfg+"-"+stamp()+".ipa")
    part=dest.with_name("."+dest.name+".partial")
    try:
        with zipfile.ZipFile(part,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6,strict_timestamps=False) as z:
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
        shutil.rmtree(payload,onerror=lambda fn,path,exc: None if isinstance(exc[1],FileNotFoundError) else (_ for _ in ()).throw(exc[1]))
    except OSError as exc:
        log("PAYLOAD_CLEANUP_WARNING",payload,str(exc))
    log("RESULT=LOCAL_IPA_BUILT; IOS4_EXPERIMENTAL; DEVICE_TEST_REQUIRED; LOCAL_ONLY")

def ios4_dualview(app, executable):
    import pathlib as _pathlib
    import struct as _struct
    _app = _pathlib.Path(app)
    _main = _app / executable
    _raw = bytearray(_main.read_bytes())
    def _u(o):
        if o < 0 or o+4 > len(_raw):
            raise RuntimeError('R21_MACHO_READ_OUT_OF_BOUNDS')
        return _struct.unpack_from('<I', _raw, o)[0]
    def _s(o):
        return _struct.unpack_from('<i', _raw, o)[0]
    if len(_raw)<28 or tuple(_u(o) for o in (0,4,8,12))!=(0xfeedface,12,9,2):
        raise RuntimeError('R21_EXPECTED_ARMV7_EXECUTABLE')
    _n,_sz=_u(16),_u(20)
    _at=28; _segments=[];_sections={}
    if _n>512 or _sz>len(_raw)-28:
        raise RuntimeError('R21_MACHO_COMMAND_RANGE')
    for _ in range(_n):
        _cmd,_cs=_u(_at),_u(_at+4)
        if _cs<8 or _at+_cs>28+_sz:raise RuntimeError('R21_MACHO_LOAD_COMMAND_RANGE')
        if _cmd==1:
            if _cs<56:raise RuntimeError('R21_MACHO_SEGMENT_TOO_SHORT')
            _vm,_vms,_fo,_fs,_ns=(_u(_at+x) for x in (24,28,32,36,48))
            if _ns>200 or _cs<56+68*_ns:raise RuntimeError('R21_MACHO_SECTIONS_BAD')
            _segments.append((_vm,_vms,_fo,_fs))
            for _j in range(_ns):
                _sec=_at+56+68*_j
                _name=bytes(_raw[_sec:_sec+16]).split(b'\0',1)[0]
                _seg=bytes(_raw[_sec+16:_sec+32]).split(b'\0',1)[0]
                _sections[(_seg,_name)]=(_u(_sec+32),_u(_sec+36),_u(_sec+40))
        _at+=_cs
    if _at != 28+_sz:raise RuntimeError('R21_MACHO_COMMAND_TOTAL')
    def _vmo(vm,size=4):
        for _vm,_vms,_fo,_fs in _segments:
            if _vm<=vm and vm+size<=_vm+_fs:
                _off=_fo+vm-_vm
                if 0<=_off and _off+size<=len(_raw):return _off
        raise RuntimeError('R21_UNMAPPED_VM_'+hex(vm))
    _classsec=_sections.get((b'__DATA',b'__objc_classlist'))
    _typesec=_sections.get((b'__TEXT',b'__swift5_types'))
    if not _classsec:
        print('R22_DUALVIEW=SKIP_NO_OBJC_CLASSLIST',flush=True)
        return
    _cv,_cn,_cf=_classsec
    _tv,_tn,_tf=(_typesec if _typesec else (0,0,0))
    if _cn%4 or _tn%4 or _cn>65536 or _tn>65536:
        raise RuntimeError('R22_INVALID_CLASS_OR_TYPES_SECTION_SIZE')
    if _cn==0:
        print('R22_DUALVIEW=SKIP_EMPTY_CLASSLIST',flush=True)
        return
    # Historical iOS5 Dual-View: __swift5_types uses 32-bit relative
    # type-descriptor references; direct records carry kind 0.
    _descs=set()
    for _i in range(_tn//4):
        _rel=_s(_tf+4*_i)
        if (_rel&3)==0 and _rel!=0:
            _descs.add((_tv+4*_i+_rel)&0xffffffff)
    _changed=[];_native=0;_already=0
    for _i in range(_cn//4):
        _c=_u(_cf+4*_i)
        _dat=_vmo(_c+16)
        _before=_u(_dat)
        _low=_before&3
        if _low == 0:
            _native+=1
            continue
        # Swift ClassMetadata::Description, not the ObjC class-ro data.
        _desc=_u(_vmo(_c+0x2c))
        if _desc not in _descs:
            raise RuntimeError('R21_TAGGED_CLASS_NOT_IN_SWIFT_TYPE_REGISTRY_INDEX_'+str(_i))
        _new=_before & ~3
        _vmo(_new,4)
        _struct.pack_into('<I',_raw,_dat,_new)
        _changed.append((_i,hex(_c),hex(_before),hex(_new)))
    if not _changed:
        print('R22_DUALVIEW=NO_TAGGED_SWIFT_CLASS_TO_NORMALIZE',flush=True)
        return
    _tmp=_main.with_name(_main.name+'.r20-tmp')
    try:
        _tmp.write_bytes(_raw)
        _tmp.chmod(_main.stat().st_mode&0o777)
        _tmp.replace(_main)
    finally:
        if _tmp.exists():_tmp.unlink()
    print('R21_SWIFT_TYPE_DESCRIPTOR_COUNT='+str(len(_descs)),flush=True)
    print('R21_SWIFT_CLASSES_NORMALIZED='+repr(_changed),flush=True)
    print('R21_UNTAGGED_CLASSES_PRESERVED='+str(_native),flush=True)
    print('R21_DUAL_VIEW_SOURCE=HISTORICAL_IOS5_LIBSWIFTCORE_STATIC_REGISTRY_PLUS_FOREIGN_IMAGE_FALLBACK',flush=True)

import sqlite3, struct

def commands(b):
    magic,cpu,sub,kind,n,sz,_=struct.unpack_from('<7I',b)
    if (magic,cpu,sub&0xffffff)!=(0xfeedface,12,9):raise RuntimeError('Expected ARMv7 Mach-O')
    off=28
    for _ in range(n):
        c,size=struct.unpack_from('<II',b,off)
        if size<8 or off+size>28+sz:raise RuntimeError('Invalid Mach-O command')
        yield c,off,size
        off+=size
    if off!=28+sz:raise RuntimeError('Invalid Mach-O command total')

def dylib_name(b,o,n):
    k=struct.unpack_from('<I',b,o+8)[0]
    return bytes(b[o+k:o+n]).split(b'\0',1)[0].decode()

def symbols(b):
    for c,o,n in commands(b):
        if c!=2:continue
        so,ns,st,ss=struct.unpack_from('<4I',b,o+8)
        for j in range(ns):
            x,t,sec,desc,val=struct.unpack_from('<IBBHI',b,so+12*j)
            if not x or x>=ss or t&0xe0 or not t&1:continue
            name=bytes(b[st+x:st+ss]).split(b'\0',1)[0].decode(errors='replace')
            yield name,t,desc,val

def universal_provider_catalog(fw, db):
    # Exported definitions and actual LC_REEXPORT_DYLIB edges only. No synthetic symbols.
    exports={}; edges={}
    for p in release_files(fw,'*.dylib'):
        b=p.read_bytes(); cs=list(commands(b))
        ids=[dylib_name(b,o,n) for c,o,n in cs if c==0xd]
        if len(ids)!=1:raise RuntimeError('Invalid provider identity: '+str(p))
        k=ids[0];exports[k]={s for s,t,d,v in symbols(b) if t&0xe in (2,0xe,0xa)}
        edges[k]=[dylib_name(b,o,n) for c,o,n in cs if c==0x8000001f]
    from functools import lru_cache
    @lru_cache(None)
    def native_owners(sym):
        return frozenset(r[0] for r in db.execute('select provider_install_name from providers where runtime_symbol=?',(sym,)))
    def covers(path,sym,seen=frozenset()):
        if path in seen:return False
        if path in exports:
            return sym in exports[path] or any(covers(x,sym,seen|{path}) for x in edges[path])
        return path in native_owners(sym)
    def reexports(path,owner,seen=frozenset()):
        if path==owner:return True
        if path in seen:return False
        return any(reexports(x,owner,seen|{path}) for x in edges.get(path,()))
    return exports,edges,native_owners,covers,reexports


def native_link_option(owner,sdk):
    # An Atlas match is a native symbol fact, not authorization to guess an ABI.
    # Only public SDK framework/library surfaces actually present can be linked.
    m=re.fullmatch(r'/System/Library/Frameworks/([A-Za-z0-9_]+)\.framework/(?:Versions/[^/]+/)?[^/]+',owner)
    if m:
        name=m.group(1);p=sdk/'System/Library/Frameworks'/(name+'.framework')
        if (p/(name+'.tbd')).is_file() or (p/name).is_file():return ('-framework',name)
    m=re.fullmatch(r'/usr/lib/(lib[A-Za-z0-9_.+\-]+)\.dylib',owner)
    if m:
        p=sdk/'usr/lib'/m.group(1)
        if Path(str(p)+'.tbd').is_file():return (str(p)+'.tbd',)
        if Path(str(p)+'.dylib').is_file():return (str(p)+'.dylib',)
    return None


def ios4_cyberkit_builtins(archive,extra,folder,bin,env):
    # CyberKit's force-loaded compiler-rt member already supplies __mulodi4.
    # Do not mutate the installed archive or the RuntimeView symlink.
    candidates=[Path(x) for i,x in enumerate(extra) if i>=3
                and extra[i-3:i]==['-Xlinker','-force_load','-Xlinker']
                and Path(x).name=='libCyberKitEmbedded-armv7.a']
    if len(candidates)!=1:return None
    ck=candidates[0]
    ar=bin/'ar'
    if not ar.is_file():ar=Path('/usr/bin/ar')
    member='mulodi4.c.o';provider='CKEmbeddedRealCompilerRTMulodi4.armv7.o'
    def members(p):
        return subprocess.check_output([str(ar),'-t',str(p)],env=env,text=True).splitlines()
    def defs(p,m):
        b=subprocess.check_output([str(ar),'-p',str(p),m],env=env)
        return {name for name,t,d,v in symbols(b) if t&0xe in (2,0xe,0xa)}
    before=members(archive)
    if before.count(member)!=1 or members(ck).count(provider)!=1:return None
    if defs(archive,member)!={'___mulodi4'} or '___mulodi4' not in defs(ck,provider):return None
    # Force-loading the original archive means including every member. Pass
    # the remaining members directly instead of rebuilding its symbol table.
    dest=folder/'iOS4LinkInputs'
    dest.mkdir(exist_ok=True)
    objects=[]
    for i,name in enumerate(before):
        if name==member or name in ('__.SYMDEF','__.SYMDEF SORTED','__.SYMDEF_64','__.SYMDEF_64 SORTED','/','//','/SYM64/'):continue
        b=subprocess.check_output([str(ar),'-p',str(archive),name],env=env)
        if len(b)<28 or b[:4]!=b'\xce\xfa\xed\xfe' or struct.unpack_from('<I',b,4)[0]!=12 or struct.unpack_from('<I',b,12)[0]!=1:
            raise RuntimeError('Unexpected compiler builtins object: '+name)
        obj=dest/('%03d-' % i+Path(name).name)
        obj.write_bytes(b);objects.append(obj)
    if not objects:raise RuntimeError('No remaining compiler builtins objects')
    log('IOS4_PROVIDER_DUPLICATE_RESOLVED','___mulodi4','KEEP',provider,'OMIT_MEMBER',member,'DIRECT_OBJECTS',len(objects))
    return objects


def ios4_swift_overlay_markers(clang, sdk, folder, env=None):
    """Produce a lazy archive of the five missing Swift force-load data markers.

    One symbol per archive member: no -force_load, no undefined-symbol
    exemption, and no fake Swift functions or Apple framework interfaces.
    Called only by the iOS 4 ARMv7 link routes. Real API gaps remain errors.
    """
    import os, struct, subprocess, tempfile
    from pathlib import Path
    clang, sdk, folder = map(Path, (clang, sdk, folder))
    names = ('swiftAVFoundation', 'swiftCoreAudio', 'swiftCoreMedia',
             'swiftMediaPlayer', 'swiftsimd')
    ar = clang.parent / 'ar'
    if not ar.is_file():
        ar = Path('/usr/bin/ar')
    dest = folder / 'libSwiftOverlayMarkers.a'
    with tempfile.TemporaryDirectory(prefix='SwiftOverlayMarkers-', dir=str(folder)) as tmp:
        work = Path(tmp)
        objects = []
        for name in names:
            sym = '__swift_FORCE_LOAD_$_' + name
            source = work / (name + '.S')
            obj = work / (name + '.o')
            source.write_text('.section __DATA,__data\n.p2align 2\n.globl '+sym+'\n'+sym+':\n.long 0\n', encoding='ascii')
            subprocess.run([str(clang), '-target', 'armv7-apple-ios5.0',
                            '-isysroot', str(sdk), '-c', str(source), '-o', str(obj)],
                           env=env, check=True)
            b = obj.read_bytes()
            if len(b)<28 or b[:4]!=b'\xce\xfa\xed\xfe' or struct.unpack_from('<III', b, 4)!=(12,9,1):
                raise RuntimeError('Expected ARMv7 Mach-O marker object: '+name)
            objects.append(str(obj))
        archive = work / dest.name
        subprocess.run([str(ar), 'rcs', str(archive)]+objects, env=env, check=True)
        os.replace(str(archive), str(dest))
    print('IOS4_SWIFT_OVERLAY_MARKERS', dest, 'ARMV7', 'LAZY_ARCHIVE', ','.join(names), flush=True)
    return dest


def ios4_objc_runtime_archive(cmd, sdk, kinds, env=None):
    """Real ARC/exception primitives, individually lazy-linked on iOS 4 ARMv7."""
    import os, struct, subprocess, tempfile
    from pathlib import Path
    clang=Path(cmd[0]); ar=clang.parent/'ar'
    if not ar.is_file(): ar=Path('/usr/bin/ar')
    if cmd.count('-o')!=1: raise RuntimeError('Expected one iOS4 output argument')
    folder=Path(cmd[cmd.index('-o')+1]).parent
    dest=folder/'libObjC4RuntimeSupport.a'
    sources={
        'strong': ('_objc_storeStrong', r"""extern void *objc_retain(void *);
extern void objc_release(void *);
void objc_storeStrong(void **slot, void *value) {
    void *previous = *slot;
    if (previous == value) return;
    value = objc_retain(value);
    *slot = value;
    objc_release(previous);
}
"""),
        'terminate': ('_objc_terminate', r"""/* objc4 objc-exception.mm: forward to the active C++ terminate handler. */
extern __attribute__((noreturn)) void legacy_cxx_terminate(void) __asm__("__ZSt9terminatev");
__attribute__((noreturn)) void objc_terminate(void) { legacy_cxx_terminate(); }
"""),
    }
    with tempfile.TemporaryDirectory(prefix='ObjC4RuntimeSupport-',dir=str(folder)) as td:
        work=Path(td); objects=[]
        for kind in sorted(kinds):
            symbol, source=sources[kind]; c=work/(kind+'.c'); obj=work/(kind+'.o')
            c.write_text(source,encoding='ascii')
            subprocess.run([str(clang),'-target','armv7-apple-ios5.0','-isysroot',str(sdk),
                            '-x','c','-fno-builtin','-fno-stack-protector','-Os','-c',str(c),'-o',str(obj)],env=env,check=True)
            b=obj.read_bytes()
            if len(b)<28 or b[:4]!=b'\xce\xfa\xed\xfe' or struct.unpack_from('<III',b,4)!=(12,9,1):
                raise RuntimeError('Expected ARMv7 runtime object: '+symbol)
            objects.append(str(obj))
        out=work/dest.name
        subprocess.run([str(ar),'rcs',str(out)]+objects,env=env,check=True)
        os.replace(str(out),str(dest))
    print('ATLAS_IOS4_OBJC_RUNTIME_ARCHIVE',dest,','.join(sorted(kinds)),'LAZY',flush=True)
    return str(dest)


def ios4_objc_runtime_selection(external, native_owners, exports, fw, cmd):
    # Use only native or actual active profile exports. Do not mix C++ runtimes.
    from pathlib import Path
    def private(sym):
        return sorted(str(fw/Path(ident).name) for ident,syms in exports.items()
                      if sym in syms and ident.startswith(('@rpath/','@loader_path/'))
                      and (fw/Path(ident).name).is_file())
    def missing(sym):
        return sym in external and not native_owners(sym) and not private(sym)
    kinds=[]; providers=set()
    if missing('_objc_storeStrong'):
        selected=set(); valid=True
        for sym in ('_objc_retain','_objc_release'):
            if native_owners(sym): continue
            opts=private(sym)
            if len(opts)!=1: valid=False; break
            selected.add(opts[0])
        if valid:
            kinds.append('strong'); providers.update(selected)
        else: print('ATLAS_IOS4_OBJC_PROVIDER_DEFER','objc_storeStrong','retain/release ownership not unique',flush=True)
    if missing('_objc_terminate'):
        # Only an exact provider from the existing C++ chain may supply terminate.
        opts=private('__ZSt9terminatev')
        active=[p for p in opts if p in cmd]
        if len(active)==1:
            kinds.append('terminate');providers.add(active[0])
        elif not active and len(opts)==1 and any(str(x).endswith(('/libCXX4B.dylib','/libc++.1.dylib','/libc++abi.dylib')) for x in cmd):
            kinds.append('terminate');providers.add(opts[0])
        else: print('ATLAS_IOS4_OBJC_PROVIDER_DEFER','objc_terminate','C++ terminate ownership not unique in active profile',flush=True)
    return kinds,providers


def ios4_system_uikit_archive(cmd, sdk, symbols_needed, env=None):
    """Historical and limited iOS4 API support, lazy per-symbol object members."""
    import os, struct, subprocess, tempfile
    from pathlib import Path
    clang=Path(cmd[0]); ar=clang.parent/'ar'
    if not ar.is_file(): ar=Path('/usr/bin/ar')
    if cmd.count('-o')!=1: raise RuntimeError('Expected one iOS4 output argument')
    folder=Path(cmd[cmd.index('-o')+1]).parent
    dest=folder/'libIOS4SystemUIKitCompat.a'
    sources = {'_clock_gettime': ('c', '/* Recovered OldSnap ClockCompat: wall clock plus Mach monotonic time.\n * Mach absolute time on legacy OS does not guarantee modern suspend semantics.\n */\n#define _DARWIN_C_SOURCE 1\n#include <stdint.h>\n#include <time.h>\n#include <sys/time.h>\n#include <mach/mach_time.h>\n#include <errno.h>\nint legacy_clock_gettime(int clock_id,struct timespec *ts) __asm__("_clock_gettime");\nint legacy_clock_gettime(int clock_id,struct timespec *ts) {\n    if (!ts) {errno=EFAULT;return -1;}\n    if (clock_id == CLOCK_REALTIME) {\n        struct timeval tv;\n        if (gettimeofday(&tv,0)!=0) return -1;\n        ts->tv_sec=tv.tv_sec;ts->tv_nsec=(long)tv.tv_usec*1000L;return 0;\n    }\n    if (clock_id == CLOCK_MONOTONIC || clock_id == CLOCK_UPTIME_RAW ||\n        clock_id == CLOCK_MONOTONIC_RAW) {\n        mach_timebase_info_data_t info;\n        if (mach_timebase_info(&info)!=KERN_SUCCESS || !info.denom || !info.numer) {errno=EINVAL;return -1;}\n        uint64_t ticks=mach_absolute_time(), q=ticks/info.denom;\n        uint64_t frac=((ticks%info.denom)*info.numer)/info.denom;\n        if (q>(UINT64_MAX-frac)/info.numer) {errno=EOVERFLOW;return -1;}\n        uint64_t ns=q*info.numer+frac, sec=ns/1000000000ULL;\n        if (sec>INT32_MAX) {errno=EOVERFLOW;return -1;}\n        ts->tv_sec=(time_t)sec;ts->tv_nsec=(long)(ns%1000000000ULL);return 0;\n    }\n    errno=EINVAL;return -1;\n}\n'), '_dirfd': ('c', '/* Historical Darwin Libc-594.9.4 dirent.h: DIR begins with its int fd.\n * The old public dirfd macro read that field, not a separate symbol. */\n#include <dirent.h>\n#include <errno.h>\n#include <string.h>\nint legacy_dirfd(DIR *d) __asm__("_dirfd");\nint legacy_dirfd(DIR *d) {\n    if (!d) {errno=EINVAL;return -1;}\n    int fd; __builtin_memcpy(&fd,d,sizeof(fd));return fd;\n}\n'), '_fclonefileat': ('c', '/* No copy-on-write file cloning on the iOS 4 filesystem/kernel.\n * Report unsupported operation, allowing caller\'s ordinary copy fallback.\n * Never create a hard link or pretend a clone succeeded. */\n#include <stdint.h>\n#include <errno.h>\nint legacy_fclonefileat(int srcfd,int dstfd,const char *path,uint32_t flags) __asm__("_fclonefileat");\nint legacy_fclonefileat(int srcfd,int dstfd,const char *path,uint32_t flags) {\n    (void)srcfd;(void)dstfd;(void)path;(void)flags;errno=ENOTSUP;return -1;\n}\n'), '_openat': ('c', '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\nint legacy_openat(int fd,const char *p,int flags,...) __asm__("_openat");\nint legacy_openat(int fd,const char *p,int flags,...) {\n    if (!path_valid(p)) return -1;\n    mode_t mode=0;\n    if (flags&O_CREAT) {va_list ap;va_start(ap,flags);mode=(mode_t)va_arg(ap,int);va_end(ap);}\n    if (direct_path(fd,p)) return perform(L_OPEN,p,NULL,flags,mode);\n    return relative_at(L_OPEN,fd,p,NULL,flags,mode);\n}\n'), '_unlinkat': ('c', '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\nint legacy_unlinkat(int fd,const char *p,int flags) __asm__("_unlinkat");\nint legacy_unlinkat(int fd,const char *p,int flags) {\n    if (flags!=0 && flags!=AT_REMOVEDIR) {errno=EINVAL;return -1;}\n    if (!path_valid(p)) return -1;\n    if (direct_path(fd,p)) return perform(L_UNLINK,p,NULL,flags,0);\n    return relative_at(L_UNLINK,fd,p,NULL,flags,0);\n}\n'), '_linkat': ('c', '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\nint legacy_linkat(int oldfd,const char *a,int newfd,const char *b,int flags) __asm__("_linkat");\nint legacy_linkat(int oldfd,const char *a,int newfd,const char *b,int flags) {\n    if (flags!=0 && flags!=AT_SYMLINK_FOLLOW) {errno=EINVAL;return -1;}\n    if (!path_valid(a)||!path_valid(b)) return -1;\n    /* Old Darwin link() follows symlinks. No race-free no-follow equivalent. */\n    if (flags==0) {errno=ENOTSUP;return -1;}\n    if (direct_path(oldfd,a) && direct_path(newfd,b)) return link(a,b);\n    /* Two independent relative roots cannot be represented by one thread cwd.\n     * Do not turn directory descriptors back into path strings. */\n    if (a[0]!=\'/\' && b[0]!=\'/\' && oldfd!=newfd) {errno=ENOTSUP;return -1;}\n    int fd=a[0]==\'/\' ? newfd : oldfd;\n    return relative_at(L_LINK,fd,a,b,flags,0);\n}\n'), '_NSForegroundColorAttributeName': ('m', '/* Historical ElementOld NSForegroundColorAttributeName provider: NSColor. */\n#import <Foundation/Foundation.h>\nNSString *const NSForegroundColorAttributeName = @"NSColor";\n'), '_UIKeyboardWillChangeFrameNotification': ('m', '/* Magnistra iOS4 keyboard compatibility: bridge existing show/hide events.\n * These are the transitions iOS4 exposes; not a modern arbitrary-frame observer. */\n#import <Foundation/Foundation.h>\nextern NSString *const UIKeyboardWillShowNotification;\nextern NSString *const UIKeyboardWillHideNotification;\nNSString *const UIKeyboardWillChangeFrameNotification = @"UIKeyboardWillChangeFrameNotification";\n@interface LegacyIOS4KeyboardNotifications : NSObject\n@end\n@implementation LegacyIOS4KeyboardNotifications\n+ (void)load {\n    NSNotificationCenter *center=[NSNotificationCenter defaultCenter];\n    LegacyIOS4KeyboardNotifications *o=[[self alloc] init];\n    [center addObserver:o selector:@selector(transition:) name:UIKeyboardWillShowNotification object:nil];\n    [center addObserver:o selector:@selector(transition:) name:UIKeyboardWillHideNotification object:nil];\n    /* Observer lifetime is intentionally the process lifetime, as on iOS4. */\n}\n- (void)transition:(NSNotification *)n {\n    [[NSNotificationCenter defaultCenter] postNotificationName:UIKeyboardWillChangeFrameNotification\n                                                        object:[n object] userInfo:[n userInfo]];\n}\n@end\n')}
    sources['_inflateReset2']=('c', '/* Recovered Magnistra iOS4 inflateReset2 compatibility.\n * Old libz: reset by ending and reinitializing the same stream. The original\n * native routine is used whenever it exists. No private inflate_state layout.\n * On old libz only, the replacement can reallocate and fail with Z_MEM_ERROR;\n * it does not promise preservation of state after allocation failure.\n */\n#include <zlib.h>\n#include <dlfcn.h>\n#include <pthread.h>\n#include <limits.h>\ntypedef int (*reset2_fn)(z_streamp,int);\nstatic pthread_once_t zlib_once=PTHREAD_ONCE_INIT;\nstatic reset2_fn native_reset2;\nint legacy_inflateReset2(z_streamp stream,int windowBits) __asm__("_inflateReset2");\nstatic void resolve_reset2(void) {\n    void *h=dlopen("/usr/lib/libz.1.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        reset2_fn f=(reset2_fn)dlsym(h,"inflateReset2");\n        if (f && f!=legacy_inflateReset2) native_reset2=f;\n        /* Keep the native handle alive for the lifetime of the process. */\n    }\n}\nint legacy_inflateReset2(z_streamp stream,int windowBits) {\n    pthread_once(&zlib_once,resolve_reset2);\n    if (native_reset2) return native_reset2(stream,windowBits);\n    if (!stream || !stream->state || !stream->zalloc || !stream->zfree)\n        return Z_STREAM_ERROR;\n    int bits=windowBits;\n    if (bits==INT_MIN) return Z_STREAM_ERROR;\n    if (bits<0) {\n        if (-bits<8 || -bits>15) return Z_STREAM_ERROR;\n    } else {\n        if (bits>47) return Z_STREAM_ERROR;\n        int mode=bits&~15, size=bits&15;\n        if (mode!=0 && mode!=16 && mode!=32) return Z_STREAM_ERROR;\n        /* Ancient zlib may not accept a zero window. A maximum-sized window\n         * still accepts every valid zlib header window without weakening checks. */\n        if (!size) bits=mode|15;\n        else if (size<8) return Z_STREAM_ERROR;\n    }\n    int rc=inflateEnd(stream);\n    if (rc!=Z_OK) return rc;\n    return inflateInit2_(stream,bits,ZLIB_VERSION,(int)sizeof(z_stream));\n}\n')
    with tempfile.TemporaryDirectory(prefix='IOS4SystemUIKitCompat-',dir=str(folder)) as td:
        work=Path(td); objects=[]
        for sym in sorted(symbols_needed):
            lang,source=sources[sym]
            c=work/(sym[1:]+'.'+lang); obj=work/(sym[1:]+'.o')
            c.write_text(source,encoding='ascii')
            args=[str(clang),'-target','armv7-apple-ios5.0','-isysroot',str(sdk),
                  '-x','objective-c' if lang=='m' else 'c','-fno-builtin',
                  '-fno-stack-protector','-Os','-fno-common']
            if lang=='m':args+=['-fno-objc-arc','-fno-modules']
            subprocess.run(args+['-c',str(c),'-o',str(obj)],env=env,check=True)
            b=obj.read_bytes()
            if len(b)<28 or b[:4]!=b'\xce\xfa\xed\xfe' or struct.unpack_from('<III',b,4)!=(12,9,1):
                raise RuntimeError('Expected ARMv7 compatibility object: '+sym)
            objects.append(str(obj))
        archive=work/dest.name
        subprocess.run([str(ar),'rcs',str(archive)]+objects,env=env,check=True)
        os.replace(str(archive),str(dest))
    print('ATLAS_IOS4_SYSTEM_UIKIT_ARCHIVE',dest,','.join(sorted(symbols_needed)),'LAZY',flush=True)
    print('IOS4_COMPAT_LIMITS','CLONE_ENOTSUP','LINKAT_FOLLOW_SINGLE_ROOT_ONLY','OPENAT_ATOMIC_CLOEXEC_UNAVAILABLE','CLOCK_SUSPEND_SEMANTICS_LEGACY','KEYBOARD_SHOW_HIDE_BRIDGE',flush=True)
    return str(dest)


def ios4_system_uikit_selection(external, native_owners, exports):
    known = {'_unlinkat', '_linkat', '_fclonefileat', '_NSForegroundColorAttributeName', '_clock_gettime', '_openat', '_dirfd', '_UIKeyboardWillChangeFrameNotification', '_inflateReset2'}
    return sorted(sym for sym in external.intersection(known)
                  if not native_owners(sym) and not any(sym in symbols for symbols in exports.values()))


def ios4_foundation_protection_object(cmd, sdk, env=None):
    """Historical Magnistra iOS4 protection fallback; direct local definition."""
    import os, struct, subprocess, tempfile
    from pathlib import Path
    clang=Path(cmd[0])
    if cmd.count('-o')!=1: raise RuntimeError('Expected one iOS4 output argument')
    folder=Path(cmd[cmd.index('-o')+1]).parent
    dest=folder/'FoundationFileProtection.o'
    source='''/* Historical Magnistra iOS4 compatibility. Complete is more restrictive
 * than CompleteUntilFirstUserAuthentication. Never map to None. */
#import <Foundation/Foundation.h>
NSString *const NSFileProtectionCompleteUntilFirstUserAuthentication = @"NSFileProtectionComplete";
'''
    with tempfile.TemporaryDirectory(prefix='FoundationFileProtection-',dir=str(folder)) as td:
        work=Path(td); src=work/'FoundationFileProtection.m'; obj=work/dest.name
        src.write_text(source,encoding='ascii')
        subprocess.run([str(clang),'-target','armv7-apple-ios5.0','-isysroot',str(sdk),
                        '-x','objective-c','-fno-objc-arc','-fno-modules','-fno-common','-Os',
                        '-c',str(src),'-o',str(obj)],env=env,check=True)
        b=obj.read_bytes()
        if len(b)<28 or b[:4]!=bytes.fromhex('cefaedfe') or struct.unpack_from('<III',b,4)!=(12,9,1):
            raise RuntimeError('Expected ARMv7 Foundation file-protection object')
        os.replace(str(obj),str(dest))
    print('ATLAS_IOS4_FOUNDATION_FILE_PROTECTION', '_NSFileProtectionCompleteUntilFirstUserAuthentication',
          'LOCAL_DEFINITION', 'NSFileProtectionComplete', 'STRICTER_WHILE_LOCKED',flush=True)
    return str(dest)


def ios4_atlas_private_route(ident, sym, fw, covers, reexports):
    # These recovered system sublibraries cannot be linked directly by clients.
    # Keep their actual exports reachable through the established reexport bridges.
    routes = {
        '@rpath/libDispatch5.dylib': '@rpath/libD5V7.dylib',
        '@rpath/libXPC4.dylib': '@rpath/libSys4Full.dylib',
    }
    wrapper = routes.get(ident)
    if wrapper is None:
        return ident
    if not ((fw / Path(wrapper).name).is_file() and
            reexports(wrapper, ident) and covers(wrapper, sym)):
        log('ATLAS_IOS4_UMBRELLA_UNAVAILABLE', sym, ident, wrapper)
        return None
    log('ATLAS_IOS4_UMBRELLA_ROUTE', sym, ident, wrapper)
    return wrapper


def ios4_atlas_prelink(cmd, atlas, sdk, fw, env=None):
    """Resolve iOS4 ARMv7 link inputs against the selected Atlas and real providers.

    This is a conservative input pass: archive symbol inventories include unused
    members, so they are not proof that a symbol will occur in the linked image.
    No archive is force-loaded by this pass. The final binding/closure gate remains
    authoritative. No new API implementation or undefined-symbol waiver is made.
    """
    import re, sqlite3, subprocess
    from pathlib import Path
    from collections import defaultdict
    cmd = list(map(str, cmd))
    atlas, sdk, fw = map(Path, (atlas, sdk, fw))
    nm = Path(cmd[0]).parent / 'nm'
    if not nm.is_file():
        nm = Path('/usr/bin/nm')
    req, defs, inputs = set(), set(), set()
    # The input order is preserved. Scan each explicit object/archive once, not
    # the whole SDK and not the installed toolchain's unrelated libraries.
    for arg in cmd[1:]:
        p = Path(arg)
        if p.suffix not in ('.o', '.a') or not p.is_file():
            continue
        p = p.resolve()
        if p in inputs:
            continue
        inputs.add(p)
        result = subprocess.run([str(nm), '-arch', 'armv7', '-g', '-m', str(p)],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                encoding='utf-8', errors='replace')
        if result.returncode:
            raise RuntimeError('iOS4 Atlas cannot read link input '+str(p)+': '+result.stderr.strip()[:400])
        for line in result.stdout.splitlines():
            m = re.search(r'(?<![-\w])external\s+(\S+)', line)
            if not m:
                continue
            sym = m.group(1)
            if not sym.startswith('_'):
                continue
            if '(undefined)' in line:
                if not re.search(r'\bweak\s+(?:private\s+)?external\b', line):
                    req.add(sym)
                elif sym == '_NSFileProtectionCompleteUntilFirstUserAuthentication':
                    req.add(sym)
            else:
                defs.add(sym)
    if not inputs:
        raise RuntimeError('iOS4 Atlas prelink received no ARMv7 link inputs')
    external = req - defs
    protection_needed = '_NSFileProtectionCompleteUntilFirstUserAuthentication' in external
    db = sqlite3.connect(atlas.resolve().as_uri()+'?mode=ro', uri=True)
    try:
        exports, edges, native_owners, covers, reexports = universal_provider_catalog(fw, db)
        # Index real definitions from the selected profile, never SDK stubs or
        # providers from a different architecture/profile.
        private = defaultdict(list)
        swift = set()
        for ident, symbols_set in exports.items():
            q = fw / Path(ident).name
            if not ident.startswith(('@rpath/', '@loader_path/')) or not q.is_file():
                continue
            if q.name.startswith('libswift'):
                swift.update(symbols_set)
                continue
            for sym in external.intersection(symbols_set):
                private[sym].append((ident, str(q)))
        preferred, native_options = set(), set()
        support_kinds, support_providers = ios4_objc_runtime_selection(external, native_owners, exports, fw, cmd)
        legacy_api_symbols = ios4_system_uikit_selection(external, native_owners, exports)
        if '_inflateReset2' in legacy_api_symbols:
            zowner='/usr/lib/libz.1.dylib'
            if not all(zowner in native_owners(sym) for sym in ('_inflateEnd','_inflateInit2_')):
                raise RuntimeError('iOS4 inflateReset2 requires real native inflateEnd and inflateInit2_')
            log('ATLAS_IOS4_ZLIB_RESET2','NATIVE_FIRST','REAL_END_AND_INIT_FALLBACK')
        preferred.update(support_providers)
        missing, ambiguous, native_count = set(), set(), 0
        active = set(cmd)
        def native_active(owner, opt):
            if opt and len(opt)==2 and opt[0]=='-framework':
                return any(cmd[i:i+2]==list(opt) for i in range(len(cmd)-1))
            if opt and len(opt)==1 and opt[0] in active:
                return True
            name = Path(owner).name
            if name.startswith('lib') and '-l'+name[3:].split('.')[0] in active:
                return True
            return False
        for sym in sorted(external - swift):
            if sym.startswith('__swift_FORCE_LOAD_$_'):
                continue
            owners = native_owners(sym)
            if owners:
                native_count += 1
                # The native owner is authoritative. Add a public, SDK-backed
                # input only when there is exactly one owner and no active route.
                if len(owners)==1:
                    owner = next(iter(owners)); opt = native_link_option(owner, sdk)
                    if opt and not native_active(owner, opt):
                        native_options.add(tuple(opt))
                continue
            candidates = private.get(sym, [])
            # Select an exact, unique provider export. Multiple exporters are
            # not interchangeable: leave the original link order intact.
            if len(candidates)==1:
                ident, path = candidates[0]
                routed = ios4_atlas_private_route(ident, sym, fw, covers, reexports)
                if routed is None:
                    missing.add(sym)
                    continue
                preferred.add(str(fw / Path(routed).name) if routed != ident else path)
                print('ATLAS_IOS4_PRELINK_PRIVATE', sym, routed, flush=True)
            elif len(candidates)>1:
                ambiguous.add(sym)
            else:
                missing.add(sym)
        # AVFAudio was split from AVFoundation long after iOS4. Retire the modern
        # explicit framework input only if Atlas proves the historical owner of
        # the audio surface observed in the real failing application. Other
        # symbols still must link normally and pass the final closure gate.
        old_audio = '/System/Library/Frameworks/AVFAudio.framework/AVFAudio'
        historical = '/System/Library/Frameworks/AVFoundation.framework/AVFoundation'
        audio_surface = {
            '_AVAudioSessionCategoryPlayAndRecord', '_AVAudioSessionCategoryPlayback',
            '_AVEncoderAudioQualityKey', '_AVFormatIDKey', '_AVLinearPCMBitDepthKey',
            '_AVLinearPCMIsBigEndianKey', '_AVLinearPCMIsFloatKey',
            '_AVNumberOfChannelsKey', '_AVSampleRateKey',
            '_OBJC_CLASS_$_AVAudioPlayer', '_OBJC_CLASS_$_AVAudioRecorder',
            '_OBJC_CLASS_$_AVAudioSession',
        }
        audio = external & audio_surface
        if audio and any(cmd[i:i+2]==['-framework','AVFAudio'] for i in range(len(cmd)-1)):
            old_present = db.execute('select 1 from providers where provider_install_name=? limit 1',(old_audio,)).fetchone()
            if not old_present and all(historical in native_owners(sym) for sym in audio):
                opt = native_link_option(historical,sdk)
                if opt:
                    out=[]; i=0
                    while i<len(cmd):
                        if cmd[i:i+2]==['-framework','AVFAudio']:
                            i+=2; continue
                        out.append(cmd[i]);i+=1
                    cmd=out
                    if not native_active(historical,opt):
                        native_options.add(tuple(opt))
                    print('ATLAS_IOS4_PRELINK_FRAMEWORK_ROUTE','AVFAudio','AVFoundation',len(audio),flush=True)
        # Make proven compatibility providers visible before the modern SDK
        # framework imports. Keep all existing relative object/archive ordering;
        # do not change force-load rules, deployment, flags or other frameworks.
        # Preserve the order of already-selected private dylibs, then add new ones.
        priority = [x for x in dict.fromkeys(cmd) if x in preferred]
        priority += sorted(preferred-set(priority))
        if priority:
            cmd = [x for x in cmd if x not in preferred]
        # Keep -Xlinker pairs together: insert before the first standalone SDK
        # framework/library input, or before -o if no such argument exists.
        insertion = next((i for i in range(1,len(cmd))
                          if cmd[i-1]!='-Xlinker' and (cmd[i] in ('-framework','-weak_framework','-l') or cmd[i].startswith('-l'))),None)
        if insertion is None:
            insertion = cmd.index('-o') if '-o' in cmd else len(cmd)
        extra = ([ios4_objc_runtime_archive(cmd, sdk, support_kinds, env)] if support_kinds else []) + list(priority)
        if legacy_api_symbols: extra.insert(0, ios4_system_uikit_archive(cmd, sdk, legacy_api_symbols, env))
        if protection_needed: extra.insert(0, ios4_foundation_protection_object(cmd, sdk, env))
        for opt in sorted(native_options):
            if len(opt)==2 and any(cmd[i:i+2]==list(opt) for i in range(len(cmd)-1)):
                continue
            if len(opt)==1 and opt[0] in cmd:
                continue
            extra.extend(opt)
            print('ATLAS_IOS4_PRELINK_NATIVE_ADD', ' '.join(opt), flush=True)
        cmd[insertion:insertion] = extra
        print('ATLAS_IOS4_PRELINK', 'INPUTS',len(inputs), 'STRONG_REQUIREMENTS',len(req),
              'EXTERNAL_CANDIDATES',len(external), 'NATIVE',native_count,
              'PRIVATE_PROVIDERS',len(priority), 'AMBIGUOUS',len(ambiguous),
              'NO_EXACT_PROVIDER_CANDIDATES',len(missing),
              'ARCHIVE_INVENTORY_CONSERVATIVE', 'FINAL_GATE_RETAINED', flush=True)
        # Only candidate counts: unused archive members are not real bind gaps.
        return cmd
    finally:
        db.close()


def universal_link(cmd,cwd,env,atlas,sdk,fw,uses_swift):
    # React to actual unresolved references from selected archive members, not every
    # symbol of unused members. Retry only when an exact native owner adds an input.
    cmd = ios4_atlas_prelink(cmd, atlas, sdk, fw, env)
    db=sqlite3.connect(atlas.resolve().as_uri()+'?mode=ro',uri=True)
    try:
        exports,edges,owners,covers,reexports=universal_provider_catalog(fw,db)
        attempted=set();active=set()
        for i,x in enumerate(cmd[:-1]):
            if x=='-framework':active.add(('-framework',cmd[i+1]))
        active.update((x,) for x in cmd)
        for attempt in range(5):
            lines=[]
            process=subprocess.Popen(cmd,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',bufsize=1)
            for line in process.stdout:
                print(line,end='',flush=True)
                match=re.match(r'^\s+"([^"\n]+)", referenced from:',line)
                if match:lines.append(match.group(1))
            rc=process.wait()
            if rc==0:return
            if not lines or attempt==4:raise subprocess.CalledProcessError(rc,cmd)
            extra=[]
            for sym in sorted(set(lines)):
                native=owners(sym)
                options={opt for p in native for opt in [native_link_option(p,sdk)] if opt}
                # Already-selected providers are kept; ambiguous ownership is never guessed.
                if len(native)==1 and len(options)==1:
                    opt=next(iter(options));owner=next(iter(native))
                    # Respect existing -l aliases, including versioned install names.
                    short=Path(owner).name
                    alias='-l'+short[3:].split('.')[0] if short.startswith('lib') else ''
                    if opt not in active and opt not in attempted and alias not in cmd:
                        extra.extend(opt);attempted.add(opt);log('ATLAS_IOS4_NATIVE_LINK_ADD',sym,owner)
                        continue
                candidates=sorted(p for p in exports if covers(p,sym))
                # A uniquely defined private export can be linked explicitly when a bridge
                # does not reexport it. Never select by symbol name alone across duplicates.
                direct=[p for p in candidates if (uses_swift or not Path(p).name.startswith('libswift')) and sym in exports[p] and p.startswith('@rpath/') and (fw/Path(p).name).is_file()]
                if len(direct)==1:
                    p=direct[0]
                    p=ios4_atlas_private_route(p,sym,fw,covers,reexports)
                    if p is None:continue
                    opt=(str(fw/Path(p).name),)
                    if opt not in active and opt not in attempted:
                        extra.extend(opt);attempted.add(opt);log('ATLAS_IOS4_PRIVATE_LINK_ADD',sym,p);continue
                log('ATLAS_IOS4_UNRESOLVED',sym,'NATIVE',','.join(sorted(native)) or 'NONE','PRIVATE',','.join(candidates) or 'NONE')
            if not extra:raise subprocess.CalledProcessError(rc,cmd)
            cmd=cmd[:-2]+extra+cmd[-2:]
            log('ATLAS_IOS4_RELINK',attempt+1,shlex.join(extra))
    finally:db.close()


# Scoped ARMv7 WTFConfig mapping compatibility. Only one original archive member
# is edited in a temporary link view; no code or exports are removed.
def ios4_config_page_object(blob):
    import struct
    b=bytearray(blob)
    if struct.unpack_from('<4I',b)!=(0xfeedface,12,9,1):raise RuntimeError('WTFConfig is not ARMv7 MH_OBJECT')
    sy=None;sections=[]
    for c,o,n in commands(b):
        if c==2:sy=struct.unpack_from('<4I',b,o+8)
        elif c==1:
            count=struct.unpack_from('<I',b,o+48)[0]
            if 56+68*count>n:raise RuntimeError('Malformed WTFConfig sections')
            for i in range(count):
                p=o+56+68*i
                name=bytes(b[p:p+16]).split(b'\0',1)[0].decode()
                a,size,off,align,rel,nrel=struct.unpack_from('<6I',b,p+32)
                sections.append((name,a,size,off,rel,nrel))
    if not sy:raise RuntimeError('WTFConfig symbol table missing')
    so,ns,st,ss=sy
    if so+ns*12>len(b) or st+ss>len(b):raise RuntimeError('WTFConfig truncated symbol table')
    rows=[]
    for i in range(ns):
        x,t,sec,d,v=struct.unpack_from('<IBBHI',b,so+12*i)
        if x>=ss:raise RuntimeError('Bad WTFConfig string offset')
        end=b.find(b'\0',st+x,st+ss)
        if end<0:raise RuntimeError('Bad WTFConfig symbol name')
        rows.append((bytes(b[st+x:end]).decode('utf-8','replace'),x,t,sec,d,v))
    targets={'_vm_map':'_ck4map','_mach_vm_map':'_ck4_map64'}
    scoped=[r for r in rows if 'setPermissionsOfConfigPage' in r[0] and 'clEv' in r[0] and r[2]&0xe==0xe and r[3] and sections[r[3]-1][0]=='__text']
    if not scoped:raise RuntimeError('WTFConfig mapping lambda not found')
    text_symbols=[r for r in rows if r[2]&0xe==0xe and not r[2]&0xe0 and r[3] and sections[r[3]-1][0]=='__text' and r[0].startswith(('__Z','_Z'))]
    ranges=[]
    for r in scoped:
        start=r[5]&~1;ends=[q[5]&~1 for q in text_symbols if q[3]==r[3] and (q[5]&~1)>start]
        sec=sections[r[3]-1];ranges.append((r[3],start,min(ends,default=sec[1]+sec[2]),r[0]))
    changes=[]
    for i,(name,x,t,sec,d,v) in enumerate(rows):
        if name not in targets or t&0xe or not t&1 or v:continue
        hits=[]
        for si,(sn,a,size,off,rel,nrel) in enumerate(sections,1):
            if rel+nrel*8>len(b):raise RuntimeError('Invalid WTFConfig relocations')
            for j in range(nrel):
                ra,info=struct.unpack_from('<II',b,rel+j*8)
                if ra&0x80000000 or not info&(1<<27) or info&0xffffff!=i:continue
                site=a+ra
                owners=[r for r in ranges if si==r[0] and r[1]<=site<r[2]]
                if sn!='__text' or not owners or (info>>28) not in (5,6,7):
                    raise RuntimeError('WTFConfig map reference is not a scoped call: '+name+' '+sn+' '+hex(site))
                hits.append((hex(site),owners[0][3]))
        if not hits:raise RuntimeError('WTFConfig map symbol has no proven call relocation: '+name)
        replacement=targets[name].encode();old=name.encode()
        if len(replacement)>len(old) or any(x<q[1]<=x+len(old) for q in rows):raise RuntimeError('Unsafe shared Mach-O string table entry')
        if bytes(b[st+x:st+x+len(old)+1])!=old+b'\0':raise RuntimeError('WTFConfig import drift')
        b[st+x:st+x+len(old)]=replacement+b'\0'*(len(old)-len(replacement))
        changes.append((name,targets[name],hits))
    if not changes:raise RuntimeError('No native VM mapping call in original WTFConfig member')
    return bytes(b),changes

def ios4_config_archive_member(f):
    import os
    if f.read(8)!=b'!<arch>\n':raise RuntimeError('Not a normal CyberKit archive')
    end=os.fstat(f.fileno()).st_size;found=[]
    while f.tell()<end:
        h=f.read(60)
        if len(h)!=60 or h[58:60]!=b'`\n':raise RuntimeError('Malformed CyberKit archive header')
        name=h[:16].decode('ascii').strip();size=int(h[48:58].decode('ascii').strip());start=f.tell();off=start
        if size<0 or start+size>end:raise RuntimeError('Malformed CyberKit member size')
        if name.startswith('#1/'):
            length=int(name[3:]);
            if length>size:raise RuntimeError('Bad BSD archive name')
            name=f.read(length).rstrip(b'\0').decode('utf-8');off+=length
        elif name.endswith('/') and name not in ('/','//'):name=name[:-1]
        if name=='wtf_obj_WTFConfig.armv7.o':found.append((off,start+size-off))
        f.seek(start+size+(size&1))
    if len(found)!=1:raise RuntimeError('Expected exactly one original WTFConfig archive member: '+repr(found))
    return found[0]

def ios4_config_page_link(cmd,folder,adapter):
    import tempfile,shutil,hashlib
    candidates=[(i,Path(x)) for i,x in enumerate(cmd) if Path(x).name=='libCyberKitEmbedded-armv7.a']
    if len(candidates)!=1:raise RuntimeError('Expected one CyberKit Embedded archive')
    i,original=candidates[0]
    if not adapter.is_file():raise RuntimeError('Install iOS4 config-page adapter first')
    with original.open('rb') as f:
        off,size=ios4_config_archive_member(f);f.seek(off);blob=f.read(size)
    patched,changes=ios4_config_page_object(blob)
    if len(patched)!=size:raise RuntimeError('Archive member size changed')
    # A same-size undefined-name replacement leaves the archive symbol index
    # and member offsets intact. No ar rebuild or persistent archive duplication.
    copy=folder/original.name
    shutil.copyfile(original,copy)
    with copy.open('r+b') as f:
        f.seek(off)
        if f.read(size)!=blob:raise RuntimeError('CyberKit archive changed during copy')
        f.seek(off);f.write(patched)
    for old,new,hits in changes:log('IOS4_WTF_CONFIG_SCOPED_ROUTE',old,'->',new,'CALLS',len(hits),repr(hits))
    log('IOS4_WTF_CONFIG_ORIGINAL_SHA',hashlib.sha256(blob).hexdigest(),'ORIGINAL_ARCHIVE_UNCHANGED')
    result=list(cmd);result[i]=str(copy);result[-2:-2]=[str(adapter)]
    return result


def ios4_audio_rebind(main, atlas):
    """OldPipe A2R48 owner reconciliation, retaining all ordinal indices for dyld.

    If the entire AVFAudio slot is proven native to historical AVFoundation,
    replace that slot with the already-linked AVFoundation load command. Unlike
    changing n_desc alone, this preserves regular/lazy bind streams and all
    indirect symbol references, without leaving a missing framework dependency.
    """
    import struct, sqlite3
    from pathlib import Path
    p = Path(main)
    b = p.read_bytes()
    u32 = lambda off: struct.unpack_from('<I', b, off)[0]
    old = '/System/Library/Frameworks/AVFAudio.framework/AVFAudio'
    new = '/System/Library/Frameworks/AVFoundation.framework/AVFoundation'
    if len(b)<28 or u32(0)!=0xfeedface or u32(4)!=12 or u32(12)!=2:
        raise RuntimeError('Expected ARM Mach-O executable for iOS4 audio route')
    count, size = u32(16), u32(20)
    end = 28+size
    if end>len(b): raise RuntimeError('Invalid Mach-O commands')
    loads, cmds, bounds, streams = [], [], [], []
    sy = None; chained = False; off = 28
    load_types = {0xc,0x80000018,0x8000001f,0x80000023,0x20}
    for _ in range(count):
        c,n = struct.unpack_from('<II',b,off)
        if n<8 or off+n>end: raise RuntimeError('Invalid Mach-O command size')
        cmds.append(b[off:off+n])
        if c in load_types:
            no = u32(off+8)
            if not 24<=no<n: raise RuntimeError('Bad dylib name offset')
            name = b[off+no:off+n].split(b'\0',1)[0].decode('utf-8')
            loads.append((len(cmds)-1,c,name))
        elif c==2:
            sy=struct.unpack_from('<4I',b,off+8)
        elif c in (0x22,0x80000022):
            vals=struct.unpack_from('<10I',b,off+8)
            streams.extend((vals[i],vals[i+1],i==6) for i in (2,4,6) if vals[i+1])
        elif c==0x80000034:
            chained=True
        elif c==1:
            if n<56: raise RuntimeError('Invalid segment')
            fileoff,filesize=u32(off+32),u32(off+36)
            if fileoff and filesize: bounds.append(fileoff)
            ns=u32(off+48)
            if 56+68*ns>n: raise RuntimeError('Invalid section table')
            for i in range(ns):
                so=off+56+68*i
                section_size,section_off,flags=u32(so+36),u32(so+40),u32(so+56)
                if section_size and section_off and flags&0xff not in (1,0xc,0x12):bounds.append(section_off)
        off+=n
    if off!=end: raise RuntimeError('Mach-O command size mismatch')
    a=[i for i,x in enumerate(loads,1) if x[2]==old]
    if not a:return
    f=[i for i,x in enumerate(loads,1) if x[2]==new]
    if len(a)!=1 or len(f)!=1 or sy is None or chained:
        print('ATLAS_IOS4_AUDIO_DEFER','unsupported load topology',flush=True);return
    ao,fo=a[0],f[0]
    ai,ac,_=loads[ao-1]; fi,fc,_=loads[fo-1]
    if ac not in (0xc,0x80000018) or fc not in (0xc,0x80000018):
        print('ATLAS_IOS4_AUDIO_DEFER','unsupported load type',flush=True);return
    symoff,nsyms,stroff,strsize=sy
    if symoff+12*nsyms>len(b) or stroff+strsize>len(b):raise RuntimeError('Invalid symbol table')
    bound=set()
    # Resolve AVFAudio imports using the complete nlist library-ordinal inventory.
    for i in range(nsyms):
        strx,t,sect,desc,value=struct.unpack_from('<IBBHI',b,symoff+12*i)
        if t&0xe0 or t&0xe or not t&1 or desc>>8!=ao:continue
        if strx>=strsize:raise RuntimeError('Invalid audio import string')
        name=b[stroff+strx:stroff+strsize].split(b'\0',1)[0].decode('utf-8')
        bound.add(name)
    # Modern ld64 emits actual dyld binding opcodes in addition to nlist. Read
    # all regular, weak and lazy streams; never assume nlist is the whole closure.
    for start,length,lazy in streams:
        if start+length>len(b):raise RuntimeError('Invalid dyld bind stream')
        data=b[start:start+length]; i=0; ordinal=0; symbol=None
        def leb():
            nonlocal i
            value=0;shift=0
            while i<len(data) and shift<70:
                x=data[i];i+=1;value|=(x&127)<<shift
                if not x&128:return value
                shift+=7
            raise RuntimeError('Invalid bind LEB128')
        def record():
            if ordinal==ao:
                if not symbol:raise RuntimeError('Missing audio bind symbol')
                bound.add(symbol)
        while i<len(data):
            x=data[i];i+=1;op=x&0xf0;imm=x&15
            if op==0:
                if not lazy:break
                ordinal=0;symbol=None
            elif op==0x10:ordinal=imm
            elif op==0x20:ordinal=leb()
            elif op==0x30:ordinal=imm-16 if imm else 0
            elif op==0x40:
                j=data.find(b'\0',i)
                if j<0:raise RuntimeError('Invalid bind symbol')
                symbol=data[i:j].decode('utf-8');i=j+1
            elif op==0x50:pass
            elif op in (0x60,0x70,0x80):leb()
            elif op==0x90:record()
            elif op==0xa0:record();leb()
            elif op==0xb0:record()
            elif op==0xc0:
                times=leb();leb()
                if times:record()
            else:
                print('ATLAS_IOS4_AUDIO_DEFER','unsupported dyld bind opcode',hex(op),flush=True);return
    if not bound:
        print('ATLAS_IOS4_AUDIO_DEFER','no bound imports',flush=True);return
    db=sqlite3.connect(Path(atlas).resolve().as_uri()+'?mode=ro',uri=True)
    try:
        missing=sorted(sym for sym in bound if not db.execute('select 1 from providers where runtime_symbol=? and provider_install_name=? limit 1',(sym,new)).fetchone())
    finally:db.close()
    if missing:
        print('ATLAS_IOS4_AUDIO_DEFER','not exported by historical AVFoundation',','.join(missing),flush=True);return
    # Keep ordinal ao, but make its owner identical to slot fo. Copy the native
    # framework's version metadata, preserve the original strong/weak load kind.
    replacement=bytearray(cmds[fi]);struct.pack_into('<I',replacement,0,ac)
    cmds[ai]=bytes(replacement)
    packed=b''.join(cmds);newend=28+len(packed)
    if not bounds or min(bounds)<max(end,newend) or newend>len(b) or (newend>end and any(b[end:newend])):
        print('ATLAS_IOS4_AUDIO_DEFER','insufficient clean Mach-O header padding',flush=True);return
    out=bytearray(b);struct.pack_into('<I',out,20,len(packed));out[28:newend]=packed
    if newend<end:out[newend:end]=b'\0'*(end-newend)
    # Section offsets, symbol indices and dyld bytecode remain exactly unchanged.
    if out[max(end,newend):]!=b[max(end,newend):]:raise RuntimeError('Unexpected Mach-O payload mutation')
    p.write_bytes(out)
    print('ATLAS_IOS4_AUDIO_REBIND','OLDPIPE_A2R48_SLOT_ROUTE','ORDINAL',ao,'NATIVE_SLOT',fo,'SYMBOLS',len(bound),'DYLD_BIND_PRESERVED',','.join(sorted(bound)),flush=True)


def ios4_swiftdispatch_asyncafter(fw, atlas):
    """OldPipe's device-proven ARMv7 queue ownership route, iOS4 staged runtime only."""
    import struct
    from pathlib import Path
    p = Path(fw)/'libswiftDispatch.dylib'
    if not p.is_file(): return
    if p.is_symlink(): raise RuntimeError("Refusing to edit a runtime symlink")
    b = p.read_bytes()
    def require(ok, msg):
        if not ok: raise RuntimeError('iOS4 SwiftDispatch: '+msg)
    u32=lambda at:struct.unpack_from('<I',b,at)[0]
    require(len(b)>0x15440 and (u32(0),u32(4),u32(8)&0xffffff,u32(12))==(0xfeedface,12,9,6),'not thin ARMv7 dylib')
    # Authenticated historical helper bodies, queue/block flow and existing routes.
    checks={0xb80:'90b501af044600281cbf204600f002e8204690bd',
            0xb94:'08c09fe50cc08fe000c09ce51cff2fe198480100',
            0xba8:'10b5dff80cc0fc44dcf800c0e04710bd8a480100000000000000000000000000',
            0xae8c:'5046d4e90048', 0xae96:'06465846',
            0xae9a:'05f00ce8',0xaea8:'04f00cee',0xaeae:'04f0faef',
            0xaeb2:'3046',0xaeb8:'284604f0bced',
            0xa128:'f6f72afd',0xa14a:'f6f72dfd',
            0x15438:'00000000',0x1543c:'00000000'}
    for at,h in checks.items():
        require(b[at:at+len(bytes.fromhex(h))]==bytes.fromhex(h),'historical code drift at '+hex(at))
    # Bind records for the two header thunks are NOT in nlist. Verify their actual
    # eager binding locations, types and symbol names before using either thunk.
    segs=[];loads=[];bind=None;off=28;end=28+u32(20)
    require(end<=0xb80,'header overlaps historical helper')
    for _ in range(u32(16)):
        c,n=struct.unpack_from('<II',b,off)
        require(n>=8 and off+n<=end,'invalid load command')
        if c==1:
            vm,vs,fo,fs=struct.unpack_from('<4I',b,off+24)
            segs.append((vm,vs,fo,fs))
        elif c in (0xc,0x80000018,0x8000001f,0x80000023,0x20):
            nameoff=u32(off+8);require(24<=nameoff<n,'invalid dylib path')
            loads.append(b[off+nameoff:off+n].split(b'\0',1)[0].decode('utf-8'))
        elif c in (0x22,0x80000022):bind=struct.unpack_from('<II',b,off+16)
        off+=n
    require(off==end and bind is not None,'missing classic bind stream')
    require(segs[0][0]==0 and segs[0][2]==0 and segs[0][3]>0xaebc,'text mapping differs')
    require(any(vm<=0x15438 and 0x15440<=vm+fs and fo==vm for vm,vs,fo,fs in segs),'helper pointer mapping differs')
    bo,bs=bind;require(bo+bs<=len(b),'invalid bind stream range')
    data=b[bo:bo+bs];i=0;ordn=0;symbol=None;seg=None;offset=0;typ=1;flags=0;add=0;hits={0x15438:[],0x1543c:[]}
    def leb(signed=False):
        nonlocal i
        v=0;shift=0
        while i<len(data) and shift<70:
            x=data[i];i+=1;v|=(x&127)<<shift;shift+=7
            if not x&128:
                return v-(1<<shift) if signed and x&64 else v
        raise RuntimeError('Invalid SwiftDispatch bind LEB128')
    def record():
        require(seg is not None and 0<=seg<len(segs),'invalid bind segment')
        addr=segs[seg][0]+offset
        if addr in hits:hits[addr].append((symbol,ordn,typ,flags,add))
    while i<len(data):
        x=data[i];i+=1;op=x&0xf0;imm=x&15
        if op==0:break
        if op==0x10:ordn=imm
        elif op==0x20:ordn=leb()
        elif op==0x30:ordn=imm-16 if imm else 0
        elif op==0x40:
            j=data.find(b'\0',i);require(j>=0,'invalid symbol');symbol=data[i:j].decode('utf-8');i=j+1;flags=imm
        elif op==0x50:typ=imm
        elif op==0x60:add=leb(True)
        elif op==0x70:seg=imm;offset=leb()
        elif op==0x80:offset+=leb()
        elif op==0x90:record();offset+=4
        elif op==0xa0:record();offset+=4+leb()
        elif op==0xb0:record();offset+=4+imm*4
        elif op==0xc0:
            times=leb();skip=leb();require(times<=100000,'invalid bind count')
            for _ in range(times):record();offset+=4+skip
        else:raise RuntimeError('Unsupported SwiftDispatch bind opcode '+hex(op))
    for at,sym in ((0x15438,'_dispatch_retain'),(0x1543c,'_dispatch_release')):
        require(len(hits[at])==1,'missing or duplicate ownership binding '+hex(at))
        name,ordinal,kind,fl,ad=hits[at][0]
        require(name==sym and 1<=ordinal<=len(loads) and kind==1 and fl==0 and ad==0,'wrong ownership binding '+str(hits[at]))
        owner=loads[ordinal-1]
        require(owner in ('@rpath/libD5V7.dylib','/usr/lib/libSystem.B.dylib','/usr/lib/system/libdispatch.dylib'),'unexpected ownership provider '+owner)
        # Resolve the actual reexport graph, including D5V7 -> S4V7 / Dispatch5.
        # The installed Atlas DB supplies native exports; no nlist guess for the helper slots.
        import sqlite3
        with sqlite3.connect(Path(atlas).resolve().as_uri()+'?mode=ro', uri=True) as db:
            _, _, _, covers, _ = universal_provider_catalog(Path(fw), db)
            require(covers(owner,sym),'unresolved transitive ownership binding '+owner+' '+sym)
        print('ATLAS_IOS4_SWIFTDISPATCH_HELPER',hex(at),sym,owner,flush=True)
    patches={44630: ('05f02ee8', 'f5f793fe'), 44664: ('05f014e8', 'f5f796fe'), 44690: ('05f010e8', 'f5f775fe'), 44724: ('04f0f6ef', 'f5f778fe'), 44762: ('04f0ecef', 'f5f751fe'), 44804: ('04f04abc', 'f5f750be')}
    import hashlib
    for a,z,expected in [(44264, 44746, '7610fcfade3cebc1d3460ad323138750afd9aa644c252973fa813beb8af45a1d'), (44746, 44808, '288271e59740009f8b6254e789df8244b2bc70b327f9cb6b7a4d82e9a509f7f8'), (61818, 61822, 'f44b6e121c0a28109057bf2e3078347e992950376da6b5e074df9725df86e561'), (62984, 62988, 'db5271bd2c3c2570e3d6eeaf83678f8cb13bf329620bd1a6fea705b2a6d58a0a')]:
        code=bytearray(b[a:z])
        for at,(old,new) in patches.items():
            if a<=at<z:
                require(code[at-a:at-a+4] in (bytes.fromhex(old),bytes.fromhex(new)), 'ownership branch drift '+hex(at))
                code[at-a:at-a+4]=bytes.fromhex(old)
        require(hashlib.sha256(code).hexdigest()==expected,'asyncAfter function body drift '+hex(a))
    out=bytearray(b)
    for at,(old,new) in patches.items():
        old,new=bytes.fromhex(old),bytes.fromhex(new)
        require(b[at:at+4] in (old,new),'ownership branch drift '+hex(at))
        out[at:at+4]=new
    if out!=b:p.write_bytes(out)
    print('ATLAS_IOS4_SWIFTDISPATCH_ASYNCAFTER','OLDPIPE_ARMV7','QUEUE_RETAIN_0B80','QUEUE_RELEASE_0BA8','SIX_QUEUE_CALLS_TWO_IMPLEMENTATIONS','BLOCK_OWNERSHIP_UNCHANGED','PATCHED' if out!=b else 'ALREADY_PATCHED',flush=True)


def ios4_finalize(main,fw,atlas,uses_swift,universal=False):
    ios4_audio_rebind(main, atlas)
    if uses_swift: ios4_swiftdispatch_asyncafter(fw, atlas)
    b=bytearray(main.read_bytes());cs=list(commands(b));minos=[o for c,o,n in cs if c==0x25]
    if len(minos)!=1 or struct.unpack_from('<I',b,minos[0]+8)[0]!=0x50000 or sum(c==5 for c,o,n in cs)!=1 or any(c in (0x80000028,0x32) for c,o,n in cs):
        raise RuntimeError('Legacy startup contract failed: need crt1, LC_UNIXTHREAD and link min iOS5')
    struct.pack_into('<I',b,minos[0]+8,0x40100)
    main.write_bytes(b)
    if uses_swift:ios4_dualview(main.parent,main.name)
    b=bytearray(main.read_bytes())
    dylib_cmds={0xc,0x80000018,0x8000001f,0x80000023,0x20}
    ds=[(c,o,n,dylib_name(b,o,n)) for c,o,n in commands(b) if c in dylib_cmds]
    native=sqlite3.connect(atlas.resolve().as_uri()+'?mode=ro',uri=True); native_names={r[0] for r in native.execute('select distinct provider_install_name from providers')}
    local={}; edges={}
    for f in fw.glob('*.dylib'):
        raw=f.read_bytes();key='@rpath/'+f.name
        local[key]={s for s,t,d,v in symbols(raw) if t&0xe in (2,0xe,0xa)}
        edges[key]=[dylib_name(raw,o,n) for c,o,n in commands(raw) if c==0x8000001f]
    from functools import lru_cache
    @lru_cache(None)
    def provides(path,sym):
        if path in local:return sym in local[path] or any(provides(x,sym) for x in edges[path])
        return native.execute('select 1 from providers where runtime_symbol=? and provider_install_name=?',(sym,path)).fetchone() is not None
    # The historic provider maps cover old dyld ordinals without reordering them.
    route={
      '/usr/lib/libobjc.A.dylib':['libObjC4Compat.dylib','libObjC4Weak.dylib'],
      '/usr/lib/libSystem.B.dylib':['libS4V7.dylib','libD5V7.dylib','libSys4Full.dylib'],
      '/System/Library/Frameworks/UIKit.framework/UIKit':['libUIKitCompat.dylib'],
      '/System/Library/Frameworks/Foundation.framework/Foundation':['libF5.dylib'],
      '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation':['libCF5.dylib'],
      '/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics':['libCG5.dylib'],
      '/usr/lib/libc++.1.dylib':['libCXX4B.dylib']}
    refs={}
    for s,t,d,v in symbols(b):
        if t&0xe==0 and not v and not d&0x40:
            ordinal=d>>8
            if 1<=ordinal<=len(ds):refs.setdefault(ordinal,set()).add(s)
    # Native provider tables may not flatten native reexports: do not infer missing
    # native symbols solely from a different owner. Use exact owner, then native-global fact.
    @lru_cache(None)
    def native_any(s):return native.execute('select 1 from providers where runtime_symbol=? limit 1',(s,)).fetchone() is not None
    if universal:
        ue,uedges,uowners,ucovers,ureexports=universal_provider_catalog(fw,native)
    changes=[];unresolved=[]
    for i,(c,o,n,old) in enumerate(ds,1):
        syms=refs.get(i,set());new=old
        if old.startswith('/usr/lib/swift/') and '@rpath/'+Path(old).name in local:new='@rpath/'+Path(old).name
        elif old in route:
            gaps={s for s in syms if not provides(old,s)} if old in native_names else syms
            if gaps or old not in native_names:
                for name in route[old]:
                    k='@rpath/'+name
                    if k in local and all(provides(k,s) for s in syms):new=k;break
                if universal and new==old and gaps:
                    candidates=[p for p in sorted(ue) if ureexports(p,old) and all(ucovers(p,sym) for sym in syms)]
                    if len(candidates)==1:new=candidates[0]
                if new==old and gaps:
                    if universal:
                        for sym in sorted(gaps):log('ATLAS_IOS4_BIND_GAP',old,sym,'NATIVE',','.join(sorted(uowners(sym))) or 'NONE','PRIVATE',','.join(p for p in sorted(ue) if ucovers(p,sym)) or 'NONE')
                    unresolved.append((old,sorted(gaps)));continue
        elif old.startswith('@rpath/') and old not in local and c!=0x80000018:
            unresolved.append((old,sorted(syms) or ['<missing library>']));continue
        elif not old.startswith('@') and old not in native_names and c!=0x80000018:
            candidates=[p for p in sorted(ue) if ureexports(p,old) and all(ucovers(p,sym) for sym in syms)] if universal else []
            if len(candidates)==1:new=candidates[0]
            else:unresolved.append((old,sorted(syms) or ['<missing framework>']));continue
        elif universal and not old.startswith('@') and syms:
            gaps={sym for sym in syms if not ucovers(old,sym)}
            if gaps:
                candidates=[p for p in sorted(ue) if ureexports(p,old) and all(ucovers(p,sym) for sym in syms)]
                if len(candidates)==1:new=candidates[0]
                else:
                    for sym in sorted(gaps):log('ATLAS_IOS4_BIND_GAP',old,sym,'NATIVE',','.join(sorted(uowners(sym))) or 'NONE','PRIVATE',','.join(p for p in sorted(ue) if ucovers(p,sym)) or 'NONE')
                    missing={sym for sym in gaps if not uowners(sym)}
                    if missing:unresolved.append((old,sorted(missing)));continue
                    log('ATLAS_IOS4_NATIVE_REEXPORT_UNCONFIRMED',old,','.join(sorted(gaps)))
        if new!=old:changes.extend(['-change',old,new]);log('IOS4_POSTLINK_ROUTE',old,'->',new)
    native.close()
    if unresolved:
        for owner,missing in unresolved:
            log('ATLAS_IOS4_UNRESOLVED_GROUP',owner,len(missing),','.join(missing))
        raise RuntimeError('iOS4 runtime closure incomplete: '+str(len(unresolved))+' dependency groups; no IPA published')
    if changes:
        tool=DEV/'Toolchains/XcodeDefault.xctoolchain/usr/bin/install_name_tool'
        if not tool.is_file():tool=Path('/usr/bin/install_name_tool')
        run([tool,*changes,main])
    # Preserve the historical iOS4 UIKit identity convention used in earlier builds.
    # 1400 is the recovered iOS4.2.1 value; exact iOS4.1 identity is not yet verified.
    b=bytearray(main.read_bytes());system='/System/Library/Frameworks/UIKit.framework/UIKit'
    bridge='@rpath/libUIKitCompat.dylib';cs=list(commands(b));direct=[o for c,o,n in cs if c in dylib_cmds and dylib_name(b,o,n)==system]
    if direct:
        for o in direct:struct.pack_into('<II',b,o+16,1400<<16,1<<16)
    elif any(c in dylib_cmds and dylib_name(b,o,n)==bridge for c,o,n in cs):
        n,sz=struct.unpack_from('<II',b,16);end=28+sz;name=system.encode()+b'\0';size=(24+len(name)+3)&~3
        first=min((struct.unpack_from('<I',b,o+56+j*68+40)[0] for c,o,k in cs if c==1 for j in range(struct.unpack_from('<I',b,o+48)[0]) if struct.unpack_from('<I',b,o+56+j*68+40)[0]),default=len(b))
        if end+size>first or any(b[end:end+size]):raise RuntimeError('No space for native UIKit identity')
        cmd=bytearray(size);struct.pack_into('<6I',cmd,0,12,size,24,2,1400<<16,1<<16);cmd[24:24+len(name)]=name;b[end:end+size]=cmd;struct.pack_into('<II',b,16,n+1,sz+size)
    main.write_bytes(b);log('IOS4_LEGACY_STARTUP','LC_UNIXTHREAD','MINOS=4.1','UIKIT_IDENTITY=1400_HISTORICAL_4.2.1')

# Scoped ARMv7 JIT-call adapters; no changes to system libm or its native callers.
import struct, os, hashlib
from pathlib import Path
ROUND_TARGETS={'_floorDouble':'_ckFloorVFP','_ceilDouble':'_ckCeilVFP','_truncDouble':'_ckTruncVFP'}
ROUND_MEMBER='8-DFGSpeculativeJIT-darwin-abi.armv7.o'

def rb_require(ok,msg):
    if not ok: raise RuntimeError('DFG rounding: '+msg)

def rb_members(f):
    f.seek(0);rb_require(f.read(8)==b'!<arch>\n','not BSD archive')
    end=os.fstat(f.fileno()).st_size
    while f.tell()<end:
        h=f.read(60);rb_require(len(h)==60 and h[58:]==b'`\n','invalid archive header')
        start=f.tell();n=int(h[48:58]);rb_require(n>=0 and start+n<=end,'invalid archive size')
        name=h[:16].decode('ascii').strip();off=start
        if name.startswith('#1/'):
            l=int(name[3:]);rb_require(l<=n,'invalid archive name length');name=f.read(l).rstrip(b'\0').decode();off+=l
        elif name.endswith('/') and name not in ('/','//'):name=name[:-1]
        yield name,off,start+n-off
        f.seek(start+n+(n&1))

def rb_parse(b):
    rb_require(len(b)>=28,'truncated object')
    magic,cpu,sub,kind,n,sz,flags=struct.unpack_from('<7I',b)
    rb_require((magic,cpu,sub&0xffffff,kind)==(0xfeedface,12,9,1) and 28+sz<=len(b),'expected ARMv7 MH_OBJECT')
    sy=None;dy=None;sections=[];p=28
    for _ in range(n):
        c,s=struct.unpack_from('<II',b,p);rb_require(s>=8 and p+s<=28+sz,'bad load command')
        if c==2:sy=struct.unpack_from('<4I',b,p+8)
        elif c==11:dy=struct.unpack_from('<2I',b,p+56)
        elif c==1:
            cnt=struct.unpack_from('<I',b,p+48)[0];rb_require(56+68*cnt<=s,'bad section count')
            for i in range(cnt):
                q=p+56+i*68;name=bytes(b[q:q+16]).split(b'\0',1)[0].decode();a,size,off,al,rel,nrel,fl,r1,r2=struct.unpack_from('<9I',b,q+32)
                sections.append((name,a,size,off,rel,nrel,fl,r1))
        p+=s
    rb_require(p==28+sz and sy is not None,'missing symbol table')
    so,ns,st,ss=sy;rb_require(so+12*ns<=len(b) and st+ss<=len(b),'bad symbol table bounds')
    rows=[]
    for i in range(ns):
        x,t,sec,d,v=struct.unpack_from('<IBBHI',b,so+12*i);rb_require(x<ss,'bad string index');e=b.find(b'\0',st+x,st+ss);rb_require(e>=0,'unterminated symbol name')
        rows.append((bytes(b[st+x:e]).decode('utf8','replace'),x,t,sec,d,v))
    return rows,sections,dy,st

def rb_patch(blob):
    # Keep the original Darwin ABI symbol index for static/native references.
    # Add separate undefined symbols used only by the JIT function-pointer slots.
    b=bytearray(blob);rows,sections,dy,st=rb_parse(b)
    rb_require(dy is not None,'missing indirect symbol table');io,ni=dy;rb_require(io+4*ni<=len(b),'indirect table bounds')
    sycmd=dyscmd=None;p=28
    n=struct.unpack_from('<I',b,16)[0]
    for _ in range(n):
        c,s=struct.unpack_from('<II',b,p)
        if c==2:sycmd=p
        if c==11:dyscmd=p
        p+=s
    rb_require(sycmd is not None and dyscmd is not None,'missing tables')
    so,ns,stroff,ss=struct.unpack_from('<4I',b,sycmd+8)
    d=struct.unpack_from('<18I',b,dyscmd+8)
    rb_require(d[4]+d[5]==ns and not any(d[6:12]) and not any(d[14:]),'unsupported dynamic symbol layout')
    syms=bytearray(b[so:so+12*ns]);strings=bytearray(b[stroff:stroff+ss]);changes=[]
    for old,new in ROUND_TARGETS.items():
        hits=[(i,r) for i,r in enumerate(rows) if r[0]==old]
        rb_require(len(hits)==1,'expected unique imported '+old+'; found '+repr(hits))
        i,(_,x,t,sec,desc,v)=hits[0];rb_require(t&0xe==0 and t&1 and v==0 and i>=d[4],'not an undefined external '+old)
        direct=[];indirect=[]
        for name,a,size,off,rel,nrel,fl,r1 in sections:
            rb_require(rel+8*nrel<=len(b),'relocation bounds')
            for j in range(nrel):
                ra,info=struct.unpack_from('<II',b,rel+j*8)
                if not ra&0x80000000 and info&(1<<27) and info&0xffffff==i:
                    typ=info>>28;pc=(info>>24)&1;length=(info>>25)&3
                    rb_require(name=='__text' and ra+4<=size and off+ra+4<=len(b),'unexpected native reference location '+old)
                    ins=bytes(b[off+ra:off+ra+4]).hex()
                    direct.append((name,ra,typ,pc,length,ins))
            if fl&0xff in (6,7,0x10):
                rb_require(size%4==0 and r1+size//4<=ni,'invalid indirect section')
                for j in range(size//4):
                    if struct.unpack_from('<I',b,io+4*(r1+j))[0]==i:indirect.append((name,a+4*j,r1+j))
        rb_require(len(indirect)==1 and indirect[0][0]=='__nl_symbol_ptr','unexpected JIT pointer topology for '+old+': '+repr((direct,indirect)))
        # Never change direct call relocations. For any non-branch external relocation,
        # do not guess whether it represents a native or JIT pointer.
        rb_require(all(tup[2] in (5,6,7) and tup[3]==1 and tup[4]==2 for tup in direct),'unclassified direct relocation '+old+': '+repr(direct))
        rb_require(not any(q[0]==new for q in rows),'alias collision')
        new_index=len(syms)//12;new_x=len(strings)
        strings.extend(new.encode()+b'\0');syms.extend(struct.pack('<IBBHI',new_x,t,sec,desc,v))
        struct.pack_into('<I',b,io+4*indirect[0][2],new_index)
        changes.append((old,new,{'native_direct_unchanged':direct,'jit_pointer':indirect[0],'alias_index':new_index}))
    # Keep all old offsets/indices, append complete replacement tables.
    # This avoids moving code, relocations, or existing symbol indices.
    while len(b)%4:b.append(0)
    nsyoff=len(b);b.extend(syms);nstroff=len(b);b.extend(strings)
    while len(b)%4:b.append(0)
    struct.pack_into('<4I',b,sycmd+8,nsyoff,len(syms)//12,nstroff,len(b)-nstroff)
    struct.pack_into('<I',b,dyscmd+28,d[5]+len(changes))
    nr,nsec,ndy,_=rb_parse(b)
    rb_require(nr[:ns]==rows and nsec==sections and ndy==dy,'existing symbols/sections changed')
    rb_require([x[0] for x in nr[ns:]]==list(ROUND_TARGETS.values()),'new alias table differs')
    for name,a,size,off,rel,nrel,fl,r1 in sections:
        rb_require(b[rel:rel+8*nrel]==blob[rel:rel+8*nrel],'relocation bytes changed')
        if off and size:rb_require(b[off:off+size]==blob[off:off+size],'section bytes changed')
    return bytes(b),changes

def rb_locate(archive,verify_native=False):
    found=[];native={x:[] for x in ROUND_TARGETS};mod=False
    with Path(archive).open('rb') as f:
        for name,off,n in rb_members(f):
            if name=='CKModBridge.armv7.o':mod=True
            if name==ROUND_MEMBER or (verify_native and 'MathCommon' in name):
                f.seek(off);data=f.read(n)
                if name==ROUND_MEMBER:found.append((off,data))
                if verify_native and 'MathCommon' in name:
                    rows,secs,_,_=rb_parse(data)
                    for sym,x,t,sec,d,v in rows:
                        if sym in native and t&0xe==0xe and t&1 and sec and secs[sec-1][0]=='__text':native[sym].append(name)
    rb_require(len(found)==1 and mod,'expected DFG owner and prior modulo ABI bridge')
    if verify_native:
        rb_require(all(len(v)==1 for v in native.values()),'native MathCommon providers not unique '+repr(native))
        print('DFG_ROUND_NATIVE_OWNERS',native,flush=True)
    return found[0]

def rb_preflight(archive):
    off,blob=rb_locate(archive,True);patch,changes=rb_patch(blob)
    print('DFG_ROUND_SCOPED_PREFLIGHT',ROUND_MEMBER,hashlib.sha256(blob).hexdigest(),changes,flush=True)
    return hashlib.sha256(blob).hexdigest()

def rb_archive_inventory(archive):
    from collections import Counter
    result=Counter()
    with Path(archive).open('rb') as f:
        for name,off,n in rb_members(f):
            if name in ('/','//','/SYM64/') or name.startswith('__.SYMDEF'):continue
            f.seek(off);left=n;h=hashlib.sha256()
            while left:
                chunk=f.read(min(left,1024*1024));rb_require(bool(chunk),'truncated archive member');h.update(chunk);left-=len(chunk)
            result[(name,h.hexdigest())]+=1
    return result

def rb_apply_copy(archive,expected):
    import tempfile,subprocess,shutil,sys
    archive=Path(archive)
    off,blob=rb_locate(archive);rb_require(hashlib.sha256(blob).hexdigest()==expected,'DFG member changed since preflight')
    patch,changes=rb_patch(blob)
    before=rb_archive_inventory(archive)
    # ar must rebuild the member offsets and symbol index; only the disposable
    # archive is touched. The original installed archive is never opened for writing.
    with tempfile.TemporaryDirectory(prefix='roundabi-',dir=archive.parent) as temp:
        obj=Path(temp)/ROUND_MEMBER;obj.write_bytes(patch)
        if sys.platform=='darwin':
            ar=subprocess.check_output(['/usr/bin/xcrun','--find','ar'],text=True).strip();ranlib=subprocess.check_output(['/usr/bin/xcrun','--find','ranlib'],text=True).strip()
        else:
            ar=shutil.which('llvm-ar');ranlib=shutil.which('llvm-ranlib')
        rb_require(ar and ranlib,'Mach-O archive tools unavailable')
        subprocess.run([ar,'-r',str(archive),str(obj)],check=True)
        subprocess.run([ranlib,str(archive)],check=True)
    before[(ROUND_MEMBER,expected)]-=1
    if not before[(ROUND_MEMBER,expected)]:del before[(ROUND_MEMBER,expected)]
    _,actual=rb_locate(archive)
    # Darwin ar may pad each member to an eight-byte boundary with newlines.
    suffix=actual[len(patch):]
    rb_require(actual[:len(patch)]==patch and len(suffix)<=7 and suffix==b'\n'*len(suffix),'archive replacement differs')
    before[(ROUND_MEMBER,hashlib.sha256(actual).hexdigest())]+=1
    rb_require(rb_archive_inventory(archive)==before,'archive member parity mismatch')
    print('DFG_ROUND_ABI_ROUTE',ROUND_MEMBER,changes,'NATIVE_DIRECT_CALLS_PRESERVED ALL_OTHER_MEMBER_BYTES_UNCHANGED',flush=True)

_release_original_config_link=ios4_config_page_link
def ios4_config_page_link(cmd,folder,adapter):
    result=_release_original_config_link(cmd,folder,adapter)
    candidates=[Path(x) for x in result if Path(x).name=="libCyberKitEmbedded-armv7.a"]
    rb_require(len(candidates)==1 and candidates[0].parent.resolve()==Path(folder).resolve(),"expected disposable CyberKit archive")
    rb_apply_copy(candidates[0],'41e405090fd75d60e84e758957f50e66baf93a9016d59c723e774ecadf36df1b')
    bridge=Path(adapter).parent/"RoundABI.armv7.o"
    rb_require(bridge.is_file(),"missing rounding ABI bridge")
    result[-2:-2]=[str(bridge)]
    return result
