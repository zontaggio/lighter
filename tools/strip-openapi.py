import re,sys
# prints a PHP controller without its OpenAPI attributes
s=open(sys.argv[1]).read(); out=[]; skip=0
for line in s.split('\n'):
    if not skip and re.match(r'\s*#\[OA\\',line): skip=1; depth=0
    if skip:
        depth+=line.count('[')+line.count('(')-line.count(']')-line.count(')')
        if depth<=0: skip=0
        continue
    if line.startswith('use '): continue
    out.append(line)
print('\n'.join(out))
