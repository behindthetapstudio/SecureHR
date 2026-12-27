using Microsoft.EntityFrameworkCore;

namespace SecureHR.Core;

/// <summary>A person at Hoysala Cycleworks (an invented company) and the app roles they get in Entra ID.</summary>
public sealed record SeedPerson(int Id, string Alias, string Name, string Title, string Department, string Location,
    int? ManagerId, DateOnly Joined, string[] Roles, PayDetails Pay);

public static class Seed
{
    public const string DefaultDomain = "hoysalacycleworks.example";

    private static PayDetails Pay(long salary, string bank, string pan) => new(salary, bank, pan);

    /// <summary>Everyone, their manager, and their roles. The same list drives local sign-in and the Entra script.</summary>
    public static readonly SeedPerson[] People =
    [
        new(1, "kavya.rao", "Kavya Rao", "Founder & CEO", "Leadership", "Mysuru", null, new(2019, 4, 1),
            [Roles.Employee, Roles.Manager], Pay(3_600_000, "HCBK 0012 3400 0001", "HCWPR0001K")),
        new(2, "rohan.mehta", "Rohan Mehta", "Head of Engineering", "Engineering", "Bengaluru", 1, new(2020, 1, 6),
            [Roles.Employee, Roles.Manager], Pay(3_200_000, "HCBK 0012 3400 0002", "HCWPM0002R")),
        new(3, "sneha.iyer", "Sneha Iyer", "Senior Software Engineer", "Engineering", "Bengaluru", 2, new(2021, 7, 12),
            [Roles.Employee], Pay(2_400_000, "HCBK 0012 3400 0003", "HCWPI0003S")),
        new(4, "vikram.shetty", "Vikram Shetty", "Embedded Engineer", "Engineering", "Bengaluru", 2, new(2022, 3, 1),
            [Roles.Employee], Pay(1_800_000, "HCBK 0012 3400 0004", "HCWPS0004V")),
        new(5, "ananya.gowda", "Ananya Gowda", "HR Lead", "People", "Mysuru", 1, new(2020, 6, 15),
            [Roles.Employee, Roles.HR], Pay(2_000_000, "HCBK 0012 3400 0005", "HCWPG0005A")),
        new(6, "farhan.ali", "Farhan Ali", "Workshop Manager", "Workshop", "Mysuru", 1, new(2019, 9, 2),
            [Roles.Employee, Roles.Manager], Pay(1_200_000, "HCBK 0012 3400 0006", "HCWPA0006F")),
        new(7, "deepa.nair", "Deepa Nair", "Bike Technician", "Workshop", "Mysuru", 6, new(2023, 1, 9),
            [Roles.Employee], Pay(660_000, "HCBK 0012 3400 0007", "HCWPN0007D")),
        new(8, "karthik.hegde", "Karthik Hegde", "Sales Executive", "Sales", "Mysuru", 1, new(2022, 11, 21),
            [Roles.Employee], Pay(720_000, "HCBK 0012 3400 0008", "HCWPH0008K")),
        new(9, "lakshmi.prasad", "Lakshmi Prasad", "IT Administrator", "IT", "Mysuru", 2, new(2021, 2, 1),
            [Roles.Employee, Roles.Admin], Pay(1_400_000, "HCBK 0012 3400 0009", "HCWPP0009L")),
        new(10, "imran.khan", "Imran Khan", "Bike Technician", "Workshop", "Mysuru", 6, new(2024, 5, 6),
            [Roles.Employee], Pay(600_000, "HCBK 0012 3400 0010", "HCWPK0010I")),
    ];

    public static async Task RunAsync(HrDb db, FieldProtector protector, IDocumentStore docs, string domain, string? samplesFolder, CancellationToken ct = default)
    {
        if (await db.Employees.AnyAsync(ct)) return;

        foreach (var p in People)
            db.Employees.Add(new Employee
            {
                Id = p.Id, Upn = $"{p.Alias}@{domain}", Name = p.Name, Title = p.Title, Department = p.Department,
                Location = p.Location, ManagerId = p.ManagerId, JoinedOn = p.Joined,
            });
        await db.SaveChangesAsync(ct);

        foreach (var p in People)
            db.Sensitive.Add(await protector.ProtectAsync(p.Id, p.Pay, ct));

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        db.Leave.AddRange(
            new LeaveRequest { EmployeeId = 3, From = today.AddDays(9), To = today.AddDays(13), Type = "Earned", Reason = "Family wedding in Kochi", Status = LeaveStatus.Pending, RequestedAt = DateTimeOffset.UtcNow.AddDays(-1) },
            new LeaveRequest { EmployeeId = 4, From = today.AddDays(3), To = today.AddDays(3), Type = "Casual", Reason = "Bike service appointment", Status = LeaveStatus.Pending, RequestedAt = DateTimeOffset.UtcNow.AddHours(-5) },
            new LeaveRequest { EmployeeId = 7, From = today.AddDays(-20), To = today.AddDays(-18), Type = "Sick", Reason = "Fever", Status = LeaveStatus.Approved, DecidedById = 6, RequestedAt = DateTimeOffset.UtcNow.AddDays(-21) });
        await db.SaveChangesAsync(ct);

        // Sample files are named "<alias>--<category>.pdf" in /samples.
        if (samplesFolder is not null && Directory.Exists(samplesFolder))
            foreach (var file in Directory.EnumerateFiles(samplesFolder, "*--*.pdf").Order())
            {
                var parts = Path.GetFileNameWithoutExtension(file).Split("--");
                var owner = People.FirstOrDefault(p => p.Alias == parts[0]);
                if (owner is null) continue;
                var blob = $"{Guid.NewGuid():N}.pdf";
                await using (var s = File.OpenRead(file)) await docs.SaveAsync(blob, s, "application/pdf", ct);
                db.Documents.Add(new HrDocument
                {
                    EmployeeId = owner.Id, FileName = Path.GetFileName(file).Split("--")[1],
                    Category = parts[1].StartsWith("payslip") ? "Payslip" : char.ToUpper(parts[1][0]) + parts[1][1..].Replace('-', ' '),
                    BlobName = blob, Size = new FileInfo(file).Length, UploadedAt = DateTimeOffset.UtcNow.AddDays(-30),
                });
            }
        await db.SaveChangesAsync(ct);
    }
}
