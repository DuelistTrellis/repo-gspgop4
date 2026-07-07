/*
    Copyright (C) 2021 CodeStrikers.org
    This file is part of MeruDevTools.
    MeruDevTools is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.
    MeruDevTools is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
    You should have received a copy of the GNU General Public License
    along with MeruDevTools.  If not, see <http://www.gnu.org/licenses/>.
*/

using System.Linq;
using System.Text.RegularExpressions;
using dnlib.DotNet;
using MeruDevTools.Core.Abstractions;
using MeruDevTools.Core.Helper;

namespace MeruDevTools.Core.Stages
{
    internal class SymbolRenamer : IStage
    {
        // de4dot assigns generic sequential names (Class0, Form0, GClass1, ...) to types whose
        // original names it cannot recover. These names are themselves recognized as a
        // deobfuscation/obfuscation fingerprint (e.g. DIE flags a type literally named "Form0").
        // Rewrite them to neutral, non-sequential names, keeping any WinForms ".resources"
        // binding in sync so designer-generated forms keep working.
        private static readonly Regex SequentialName =
            new(@"^(GClass|GStruct|GInterface|GEnum|GDelegate|Class|Struct|Interface|Enum|Delegate|Form|Module)\d+$",
                RegexOptions.Compiled);

        public void Run(IContext context)
        {
            context.Logger.Info("Renaming obfuscated symbols...");
            De4dotRenamer.Rename(context.Module, context.Options.RenamerFlags);

            RemoveSequentialNameFingerprint(context);
        }

        private static void RemoveSequentialNameFingerprint(IContext context)
        {
            var module = context.Module;
            var resources = module.Resources.OfType<EmbeddedResource>()
                .ToDictionary(r => r.Name.String, r => r);

            var renamed = 0;
            foreach (var type in module.GetTypes().ToList())
            {
                if (type.IsGlobalModuleType || type.DeclaringType != null)
                    continue;
                if (!SequentialName.IsMatch(type.Name.String))
                    continue;

                var oldReflectionName = type.ReflectionFullName;
                var newName = "C" + type.MDToken.ToInt32().ToString("X8");
                type.Name = newName;
                var newReflectionName = type.ReflectionFullName;

                var oldResName = oldReflectionName + ".resources";
                if (resources.TryGetValue(oldResName, out var res))
                    res.Name = newReflectionName + ".resources";

                renamed++;
            }

            if (renamed > 0)
                context.Logger.Info(renamed + " Generic sequential type names removed.");
        }
    }
}
