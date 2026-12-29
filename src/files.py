"""Executed from a constant python3 -I -c script on Linux; stdin is data only."""
import errno
import hashlib
import json
import os
import stat
import sys
import tempfile

LIMIT = 256 * 1024
PAGE = 8192


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(path):
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError('只支持普通文件，不跟随末级符号链接。')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('文件类型已改变。')
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT or b'\0' in data:
        raise ValueError('仅支持 256 KiB 以内的 UTF-8 文本。')
    return info, data.decode('utf-8'), digest(data)


def transfer(request):
    path = request['path']
    if not os.path.isabs(path):
        raise ValueError('需要绝对路径。')
    if request['op'] == 'read':
        _, text, revision = snapshot(path)
        start = request.get('offset', 0)
        if not 0 <= start <= len(text):
            raise ValueError('offset 超出文件范围。')
        end = min(start + PAGE, len(text))
        return dict(path=path, revision=revision, content=text[start:end],
                    offset=start, nextOffset=end if end < len(text) else None, characters=len(text))

    if request['op'] != 'write':
        raise ValueError('未知文件操作。')
    data = request['content'].encode('utf-8')
    if len(data) > LIMIT or b'\0' in data:
        raise ValueError('仅支持 256 KiB 以内的 UTF-8 文本。')
    expected = request.get('revision')
    if expected is None and os.path.lexists(path):
        raise ValueError('文件已存在。请先 vm_read，并在覆盖时传入 revision。')
    # Publish only a finished file on the same filesystem. A hard link gives
    # create-only writes no-clobber semantics even if another writer races us.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.dshm-fusion-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if expected is None:
            try:
                os.link(tmp, path)
            except OSError as error:
                if error.errno in (errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.ENOSYS):
                    raise ValueError('当前目录不允许创建硬链接。为防止覆盖，未写入目标。请改用虚拟机本地目录。') from error
                raise
        else:
            info, _, current = snapshot(path)
            if expected != current:
                raise ValueError('文件已改变，请重新 vm_read；未覆盖。')
            if info.st_uid != os.geteuid():
                raise ValueError('文件不属于当前 Linux 用户。若是共享目录，请先在虚拟机本地目录中编辑自己的副本。')
            if info.st_nlink != 1 or info.st_mode & 0o7000:
                raise ValueError('拒绝替换有硬链接或带特殊权限的文件。')
            os.chmod(tmp, info.st_mode & 0o777)
            os.replace(tmp, path)
            tmp = None
    finally:
        if tmp is not None:
            os.unlink(tmp)
    return dict(path=path, bytes=len(data), revision=digest(data), created=expected is None)


if __name__ == '__main__':
    try:
        result = transfer(json.loads(sys.stdin.buffer.read()))
    except UnicodeError:
        result = {'error': '不是有效的 UTF-8 文本。'}
    except (OSError, ValueError) as error:
        result = {'error': str(error)}
    print(json.dumps(result, ensure_ascii=True))
