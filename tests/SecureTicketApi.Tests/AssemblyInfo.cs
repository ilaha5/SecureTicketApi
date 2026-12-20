using Xunit;

// Testlər ardıcıl işləyir: hər test sinfi öz verilənlər bazasını yaradır, paralel işləmə
// bağlantı limitini (PostgreSQL max_connections) aşa bilər və vaxtla bağlı ölçmələri pozar.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
