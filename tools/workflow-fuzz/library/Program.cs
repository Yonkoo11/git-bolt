// What the YAML library of GitHub's runner finds in workflows, for `../fuzz.py`. It reads one per line, in
// hexadecimal, and answers each with `refused`, or with `read` and the value of each key `uses`, in uppercase or
// lowercase. A line `.` asks for the answers to those before it.

using System.Text;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

var answers = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false), 1 << 16);
var questions = new StreamReader(Console.OpenStandardInput(), Encoding.ASCII, false, 1 << 16);
while (questions.ReadLine() is string line)
{
    if (line == ".")
    {
        answers.Write(".\n");
        answers.Flush();
        continue;
    }
    try
    {
        var values = Uses(new StreamReader(new MemoryStream(Convert.FromHexString(line)), new UTF8Encoding(false, true), true));
        answers.Write("read " + string.Join(' ', values.Select(value => Convert.ToHexString(Encoding.UTF8.GetBytes(value)))) + "\n");
    }
    catch (Exception)
    {
        answers.Write("refused\n");
    }
}

static List<string> Uses(TextReader text)
{
    var found = new List<string>();
    // For each mapping or sequence that is open: whether it is a mapping, whether a key comes next, and whether the last key was `uses`.
    var open = new Stack<(bool Mapping, bool Key, bool Uses)>();
    void Node(string scalar)
    {
        if (open.Count == 0) return;
        var (mapping, key, uses) = open.Pop();
        if (mapping && key) uses = string.Equals(scalar, "uses", StringComparison.OrdinalIgnoreCase);
        else if (mapping && uses) found.Add(scalar ?? "<no text>");
        open.Push((mapping, !key, uses));
    }
    var parser = new Parser(text);
    while (parser.MoveNext())
    {
        switch (parser.Current)
        {
            case Scalar scalar: Node(scalar.Value); break;
            case AnchorAlias alias: Node("*" + alias.Value); break;
            case MappingStart: Node(null); open.Push((true, true, false)); break;
            case SequenceStart: Node(null); open.Push((false, false, false)); break;
            case MappingEnd or SequenceEnd: open.Pop(); break;
        }
    }
    return found;
}
